from dotenv import load_dotenv
from pathlib import Path
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

from fastapi import FastAPI, APIRouter, HTTPException, Request, Response, UploadFile, File
from fastapi.responses import StreamingResponse
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from bson import ObjectId
import os
import logging
import uuid
import json
import re
import io
from datetime import datetime, timezone, timedelta
from typing import Optional, List
from pydantic import BaseModel
import bcrypt
import jwt
import requests
import asyncio

from nlp_engine import run_full_analysis, generate_hypotheses, MITRE_NAMES
from behavioral_anchors import get_all_queries_for_ttps, get_behavioral_queries

try:
    from bs4 import BeautifulSoup
    BS4_OK = True
except ImportError:
    BS4_OK = False

try:
    import pandas as pd
    import openpyxl
    EXCEL_OK = True
except ImportError:
    EXCEL_OK = False

try:
    from PIL import Image
    import pytesseract
    OCR_OK = True
except ImportError:
    OCR_OK = False

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI()
api_router = APIRouter(prefix="/api")

JWT_ALGORITHM = "HS256"

def get_jwt_secret():
    return os.environ["JWT_SECRET"]

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))

def create_access_token(user_id: str, email: str) -> str:
    return jwt.encode({"sub": user_id, "email": email, "exp": datetime.now(timezone.utc) + timedelta(minutes=60), "type": "access"}, get_jwt_secret(), algorithm=JWT_ALGORITHM)

def create_refresh_token(user_id: str) -> str:
    return jwt.encode({"sub": user_id, "exp": datetime.now(timezone.utc) + timedelta(days=7), "type": "refresh"}, get_jwt_secret(), algorithm=JWT_ALGORITHM)

async def get_current_user(request: Request) -> dict:
    token = request.cookies.get("access_token")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "access":
            raise HTTPException(status_code=401, detail="Invalid token type")
        user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        user["_id"] = str(user["_id"])
        user.pop("password_hash", None)
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def set_auth_cookies(response: Response, access: str, refresh: str):
    response.set_cookie(key="access_token", value=access, httponly=True, secure=False, samesite="lax", max_age=3600, path="/")
    response.set_cookie(key="refresh_token", value=refresh, httponly=True, secure=False, samesite="lax", max_age=604800, path="/")

# --- Auth Models ---
class RegisterReq(BaseModel):
    email: str
    password: str
    name: str = "User"

class LoginReq(BaseModel):
    email: str
    password: str

class LLMSettingsReq(BaseModel):
    provider: str = "openai"
    openrouter_key: Optional[str] = None
    openrouter_model: Optional[str] = "openai/gpt-oss-120b:free"

class AnalyzeReq(BaseModel):
    text: str
    title: str = "Manual Input"
    source_type: str = "manual"
    source_url: Optional[str] = None

class IngestURLReq(BaseModel):
    url: str

class ValidateHypReq(BaseModel):
    provider: str = "openai"
    openrouter_key: Optional[str] = None
    openrouter_model: Optional[str] = None

# --- Auth Routes ---
@api_router.post("/auth/register")
async def register(req: RegisterReq, response: Response):
    email = req.email.lower().strip()
    if await db.users.find_one({"email": email}):
        raise HTTPException(400, "Email already registered")
    doc = {"email": email, "password_hash": hash_password(req.password), "name": req.name, "role": "user", "created_at": datetime.now(timezone.utc).isoformat(), "settings": {"provider": "openai", "openrouter_key": None, "openrouter_model": "openai/gpt-oss-120b:free"}}
    result = await db.users.insert_one(doc)
    uid = str(result.inserted_id)
    access = create_access_token(uid, email)
    refresh = create_refresh_token(uid)
    set_auth_cookies(response, access, refresh)
    return {"id": uid, "email": email, "name": req.name, "role": "user"}

@api_router.post("/auth/login")
async def login(req: LoginReq, request: Request, response: Response):
    email = req.email.lower().strip()
    ip = request.client.host if request.client else "unknown"
    ident = f"{ip}:{email}"
    attempt = await db.login_attempts.find_one({"identifier": ident})
    if attempt and attempt.get("count", 0) >= 5:
        locked_until = attempt.get("locked_until")
        if locked_until and datetime.now(timezone.utc) < datetime.fromisoformat(locked_until):
            raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
        else:
            await db.login_attempts.delete_one({"identifier": ident})
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(req.password, user["password_hash"]):
        await db.login_attempts.update_one({"identifier": ident}, {"$inc": {"count": 1}, "$set": {"locked_until": (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()}}, upsert=True)
        raise HTTPException(401, "Invalid email or password")
    await db.login_attempts.delete_one({"identifier": ident})
    uid = str(user["_id"])
    access = create_access_token(uid, email)
    refresh = create_refresh_token(uid)
    set_auth_cookies(response, access, refresh)
    return {"id": uid, "email": email, "name": user.get("name", ""), "role": user.get("role", "user")}

@api_router.post("/auth/logout")
async def logout(response: Response):
    response.delete_cookie("access_token", path="/")
    response.delete_cookie("refresh_token", path="/")
    return {"message": "Logged out"}

@api_router.get("/auth/me")
async def me(request: Request):
    user = await get_current_user(request)
    return user

@api_router.post("/auth/refresh")
async def refresh_token(request: Request, response: Response):
    token = request.cookies.get("refresh_token")
    if not token:
        raise HTTPException(401, "No refresh token")
    try:
        payload = jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "refresh":
            raise HTTPException(401, "Invalid token type")
        user = await db.users.find_one({"_id": ObjectId(payload["sub"])})
        if not user:
            raise HTTPException(401, "User not found")
        uid = str(user["_id"])
        access = create_access_token(uid, user["email"])
        response.set_cookie(key="access_token", value=access, httponly=True, secure=False, samesite="lax", max_age=3600, path="/")
        return {"message": "Token refreshed"}
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid refresh token")

# --- URL Ingestion ---
@api_router.post("/analysis/ingest-url")
async def ingest_url(req: IngestURLReq, request: Request):
    await get_current_user(request)
    if not BS4_OK:
        raise HTTPException(500, "BeautifulSoup not available")
    import httpx
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ]
    resp = None
    last_error = None
    for attempt in range(3):
        try:
            verify_ssl = attempt < 2
            h = {
                "User-Agent": user_agents[attempt % len(user_agents)],
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive",
                "Upgrade-Insecure-Requests": "1",
                "Referer": "https://www.google.com/",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "cross-site",
                "Cache-Control": "max-age=0",
            }
            async with httpx.AsyncClient(follow_redirects=True, verify=verify_ssl, timeout=httpx.Timeout(60.0, connect=15.0), http2=False) as client:
                resp = await client.get(req.url, headers=h)
                if resp.status_code == 403 and attempt < 2:
                    resp = None
                    await asyncio.sleep(2)
                    continue
                resp.raise_for_status()
                break
        except httpx.HTTPStatusError as e:
            last_error = f"Server returned {e.response.status_code}. The site may be blocking automated access."
            if attempt < 2:
                await asyncio.sleep(2)
                continue
        except (httpx.ConnectError, httpx.ConnectTimeout):
            last_error = "Cannot connect to this URL. The site may be unreachable."
            if attempt < 2:
                await asyncio.sleep(1)
                continue
        except httpx.TimeoutException:
            last_error = "URL request timed out. The site may be very slow."
            if attempt < 2:
                await asyncio.sleep(1)
                continue
        except Exception as e:
            last_error = f"Failed to fetch URL: {str(e)[:150]}"
            if attempt < 2:
                await asyncio.sleep(1)
                continue

    if resp is None:
        raise HTTPException(400, last_error or "Failed to fetch URL after all retries. Try pasting the article text manually.")

    try:
        soup = BeautifulSoup(resp.text, "lxml")
    except Exception:
        soup = BeautifulSoup(resp.text, "html.parser")

    # Extract title BEFORE decomposing any tags
    title = "Untitled"
    og_title = soup.find("meta", property="og:title")
    if og_title and og_title.get("content"):
        title = og_title["content"].strip()
    else:
        meta_title = soup.find("meta", attrs={"name": "title"})
        if meta_title and meta_title.get("content"):
            title = meta_title["content"].strip()
        else:
            h1 = soup.find("h1")
            if h1:
                title = h1.get_text(strip=True)
            else:
                title_tag = soup.find("title")
                if title_tag:
                    title = title_tag.get_text(strip=True)

    for tag in soup(["script", "style", "nav", "footer", "header", "aside", "noscript", "iframe", "svg"]):
        tag.decompose()
    # Try multiple content selectors
    content = None
    for sel in ["article", '[role="main"]', ".post-content", ".entry-content", ".article-content",
                ".blog-content", ".content-body", "main", ".main-content", "#content",
                '[class*="article"]', '[class*="post"]', '[class*="blog"]', ".story-body"]:
        content = soup.select_one(sel)
        if content and len(content.get_text()) > 500:
            break
    text = content.get_text(separator="\n", strip=True) if content else ""
    # Fallback: paragraph-based extraction
    if len(text) < 200:
        paragraphs = soup.find_all("p")
        text = "\n".join(p.get_text(strip=True) for p in paragraphs if len(p.get_text(strip=True)) > 30)
    # Last fallback: body text
    if len(text) < 200:
        body = soup.find("body")
        if body:
            text = body.get_text(separator="\n", strip=True)
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    if len(text) < 100:
        raise HTTPException(400, "Content too short or could not extract meaningful text from this page. Try pasting the text manually.")
    return {"title": title[:200], "text": text[:50000], "url": req.url}

# --- Analysis Pipeline ---
async def llm_generate_analysis(text, nlp_results, title):
    """Use LLM to generate contextual hypotheses and detection queries.
    Tries Claude first (better structured output), falls back to GPT-4o."""
    ttps_str = ", ".join(f"{t[0]} (score:{t[1]})" for t in nlp_results.get("tfidf_ttps", [])[:10])
    behaviors_str = "\n".join(f"- {b}" for b in nlp_results.get("behaviors", [])[:8])
    entities = nlp_results.get("entities", {})
    ents_str = ""
    if entities.get("malware_tool"):
        ents_str += f"Malware/Tools: {', '.join(entities['malware_tool'])}\n"
    if entities.get("threat_actor"):
        ents_str += f"Threat Actors: {', '.join(entities['threat_actor'])}\n"
    cats = list(nlp_results.get("categories", {}).keys())[:5]
    iocs = nlp_results.get("iocs", {})
    iocs_str = ""
    for itype, items in iocs.items():
        if items:
            iocs_str += f"  {itype}: {', '.join(items[:5])}\n"

    prompt = f"""You are a senior threat hunter creating actionable hunting hypotheses from a threat intelligence report.

ARTICLE TITLE: {title}

ARTICLE TEXT:
{text[:4000]}

NLP-EXTRACTED CONTEXT:
- MITRE ATT&CK TTPs detected: {ttps_str or 'None'}
- Attack categories: {', '.join(cats) if cats else 'None'}
- Key behaviors observed:
{behaviors_str or '  None extracted'}
{ents_str}
- IOCs found:
{iocs_str or '  None'}

Generate 3-8 hunting hypotheses based ONLY on specific behaviors from this article. Each hypothesis MUST include detection queries for all 4 SIEM platforms.

QUERY FORMAT REQUIREMENTS:
1. Sigma: Use proper YAML detection block format with selection conditions. Include logsource, detection (selection + condition), and level fields.
2. KQL (Microsoft Defender for Endpoint): Use proper KQL syntax with DeviceProcessEvents, DeviceNetworkEvents, or DeviceRegistryEvents tables. Use where, has_any, contains, project, order by operators.
3. CrowdStrike LogScale: Use #event_simpleName= filter syntax, pipe operators, regex matching with /pattern/i, and table() output.
4. SentinelOne Deep Visibility: Use EventType filters, CONTAINS ANYCASE for field matching, pipe-separated columns output, and sort/limit.

Each query must target the SPECIFIC indicators, processes, file paths, command-line patterns, or network behaviors described in the article — NOT generic patterns.

Return ONLY valid JSON (no markdown fences, no commentary):
{{
  "hypotheses": [
    {{
      "title": "Concise title describing what to hunt for",
      "text": "If [specific behavior from article] is observed in the environment, threat hunters should investigate [what to look for] because [why this matters based on the article context]",
      "tactic": "MITRE Tactic Name",
      "technique_ids": ["T1059.001"],
      "confidence": "High",
      "confidence_score": 0.85,
      "tags": ["tag1", "tag2"],
      "queries": {{
        "sigma": "title: Detection Title\\nlogsource:\\n  category: process_creation\\n  product: windows\\ndetection:\\n  sel:\\n    CommandLine|contains:\\n      - 'specific_indicator'\\n  condition: sel\\nlevel: high",
        "kql": "DeviceProcessEvents\\n| where Timestamp > ago(7d)\\n| where ProcessCommandLine has_any (\\"indicator1\\",\\"indicator2\\")\\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine\\n| order by Timestamp desc",
        "crowdstrike": "#event_simpleName=ProcessRollup2\\n| CommandLine=/specific_pattern/i\\n| table([@timestamp,ComputerName,UserName,CommandLine])\\n| sort(@timestamp,order=desc)",
        "sentinelone": "EventType = \\"Process Creation\\"\\n| TgtProcCmdLine CONTAINS ANYCASE \\"indicator\\"\\n| columns endpoint.name, event.time, TgtProcName, TgtProcCmdLine\\n| sort -event.time | head 500"
      }}
    }}
  ]
}}"""

    models_to_try = [
        ("anthropic", "claude-4-sonnet-20250514"),
        ("openai", "gpt-4o"),
    ]

    for provider, model in models_to_try:
        try:
            from emergentintegrations.llm.chat import LlmChat, UserMessage
            chat = LlmChat(
                api_key=os.environ.get("EMERGENT_LLM_KEY", ""),
                session_id=str(uuid.uuid4()),
                system_message="You are an expert threat intelligence analyst and threat hunter. You produce precise, actionable hunting hypotheses with syntactically correct platform-specific detection queries. Always return valid JSON only. IMPORTANT: In JSON string values, use \\\\n for newlines and properly escape all backslashes as \\\\."
            )
            chat.with_model(provider, model)
            logger.info(f"Generating hypotheses with {provider}/{model}")
            resp_text = await chat.send_message(UserMessage(text=prompt))

            cleaned = resp_text.strip()
            if cleaned.startswith("```"):
                cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
                cleaned = re.sub(r"\s*```$", "", cleaned)
            # Fix common JSON escape issues from LLM output
            # Fix invalid \escape sequences by replacing single backslashes that aren't valid escapes
            def fix_json_escapes(s):
                # Replace invalid escape sequences
                s = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', s)
                return s
            cleaned = fix_json_escapes(cleaned)
            m = re.search(r"\{.*\}", cleaned, re.DOTALL)
            if m:
                try:
                    data = json.loads(m.group(0))
                except json.JSONDecodeError:
                    # More aggressive cleanup: try replacing all problematic escapes
                    raw = m.group(0)
                    raw = raw.replace('\\\n', '\\n').replace('\\\t', '\\t')
                    raw = re.sub(r'\\(?!["\\/bfnrtu{}])', r'\\\\', raw)
                    data = json.loads(raw)
                hyps = data.get("hypotheses", [])
                if hyps and len(hyps) > 0:
                    logger.info(f"Generated {len(hyps)} hypotheses via {provider}/{model}")
                    return hyps, f"{provider}/{model}"
        except Exception as e:
            logger.error(f"LLM generation failed with {provider}/{model}: {e}")
            continue

    return None, None


def build_hypotheses_from_llm(llm_hyps, nlp_ttps):
    """Structure LLM-generated hypotheses with proper IDs and NLP TTP tagging."""
    hypotheses = []
    ttp_set = {t[0] for t in nlp_ttps}
    for i, h in enumerate(llm_hyps):
        technique_ids = h.get("technique_ids", [])
        if not technique_ids and nlp_ttps:
            technique_ids = [nlp_ttps[min(i, len(nlp_ttps) - 1)][0]]
        primary_tid = technique_ids[0] if technique_ids else "T0000"
        name, tactic_fallback = MITRE_NAMES.get(primary_tid, (primary_tid, h.get("tactic", "Unknown")))
        tactic = h.get("tactic", tactic_fallback)
        tags = list(set(h.get("tags", [])))
        for tid in technique_ids:
            if tid in ttp_set:
                tags.append(f"nlp-confirmed")
                break
        hyp_id = f"llm_{primary_tid}_{i}"
        hypotheses.append({
            "id": hyp_id,
            "title": h.get("title", f"Hypothesis {i+1}"),
            "text": h.get("text", ""),
            "tactic": tactic,
            "technique_id": primary_tid,
            "technique_ids": technique_ids,
            "technique_name": name,
            "confidence": h.get("confidence", "Medium"),
            "confidence_score": float(h.get("confidence_score", 0.5)),
            "tags": list(set(tags)),
            "llm_validation": None,
            "source": "llm",
        })
    hypotheses.sort(key=lambda x: x["confidence_score"], reverse=True)
    return hypotheses


def build_queries_from_llm(llm_hyps):
    """Extract platform queries from LLM-generated hypotheses."""
    queries = []
    seen = set()
    for h in llm_hyps:
        technique_ids = h.get("technique_ids", [])
        primary_tid = technique_ids[0] if technique_ids else "T0000"
        name, tactic = MITRE_NAMES.get(primary_tid, (primary_tid, h.get("tactic", "Unknown")))
        q_data = h.get("queries", {})
        for platform in ["sigma", "kql", "crowdstrike", "sentinelone"]:
            query_text = q_data.get(platform, "")
            if query_text and query_text.strip():
                dedup_key = f"{primary_tid}_{platform}"
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    queries.append({
                        "technique_id": primary_tid,
                        "technique_name": name,
                        "tactic": tactic,
                        "platform": platform,
                        "query": query_text.strip(),
                        "source": "llm",
                    })
    return queries


@api_router.post("/analysis/run")
async def run_analysis(req: AnalyzeReq, request: Request):
    user = await get_current_user(request)
    nlp_results = run_full_analysis(req.text)

    # Try LLM generation first
    llm_hyps, model_used = await llm_generate_analysis(req.text, nlp_results, req.title)

    if llm_hyps and len(llm_hyps) > 0:
        hypotheses = build_hypotheses_from_llm(llm_hyps, nlp_results["tfidf_ttps"])
        queries = build_queries_from_llm(llm_hyps)
        # Augment with behavioral anchor queries for any TTPs not covered by LLM
        llm_tids = {q["technique_id"] for q in queries}
        for ttp_pair in nlp_results["tfidf_ttps"]:
            tid = ttp_pair[0]
            if tid not in llm_tids:
                from behavioral_anchors import BEHAVIORAL_ANCHORS
                if tid in BEHAVIORAL_ANCHORS:
                    for platform, query in BEHAVIORAL_ANCHORS[tid].items():
                        name, tactic = MITRE_NAMES.get(tid, (tid, "Unknown"))
                        queries.append({"technique_id": tid, "technique_name": name, "tactic": tactic, "platform": platform, "query": query, "source": "anchor"})
        gen_source = "llm"
        gen_model = model_used or "unknown"
    else:
        # Fallback to template-based generation
        hypotheses = generate_hypotheses(nlp_results["tfidf_ttps"], nlp_results["categories"])
        for h in hypotheses:
            h["tags"] = []
            h["title"] = f"{h['technique_name']} ({h['technique_id']})"
            h["technique_ids"] = [h["technique_id"]]
            h["source"] = "template"
        ttp_ids = [t[0] for t in nlp_results["tfidf_ttps"]]
        queries = get_all_queries_for_ttps(ttp_ids)
        for q in queries:
            name, tactic = MITRE_NAMES.get(q["technique_id"], (q["technique_id"], "Unknown"))
            q["technique_name"] = name
            q["tactic"] = tactic
            q["source"] = "anchor"
        gen_source = "template"
        gen_model = "none"

    analysis_id = str(uuid.uuid4())
    doc = {
        "id": analysis_id,
        "user_id": str(user["_id"]),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_type": req.source_type,
        "source_url": req.source_url,
        "title": req.title[:200],
        "text_preview": req.text[:500],
        "text_full": req.text,
        "generation_source": gen_source,
        "generation_model": gen_model,
        "nlp_results": {
            "tfidf_ttps": nlp_results["tfidf_ttps"],
            "categories": nlp_results["categories"],
            "behaviors": nlp_results["behaviors"],
            "entities": nlp_results["entities"],
            "keywords": nlp_results["keywords"],
            "iocs": nlp_results["iocs"],
        },
        "hypotheses": hypotheses,
        "queries": queries,
        "status": "completed",
    }
    await db.analyses.insert_one(doc)
    doc.pop("_id", None)
    doc.pop("text_full", None)
    return doc

@api_router.get("/analysis/history")
async def get_history(request: Request):
    user = await get_current_user(request)
    cursor = db.analyses.find({"user_id": str(user["_id"])}, {"_id": 0, "text_full": 0, "text_preview": 0}).sort("created_at", -1).limit(50)
    results = await cursor.to_list(50)
    return results

@api_router.get("/analysis/{analysis_id}")
async def get_analysis(analysis_id: str, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])}, {"_id": 0, "text_full": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    return doc

@api_router.delete("/analysis/{analysis_id}")
async def delete_analysis(analysis_id: str, request: Request):
    user = await get_current_user(request)
    result = await db.analyses.delete_one({"id": analysis_id, "user_id": str(user["_id"])})
    if result.deleted_count == 0:
        raise HTTPException(404, "Analysis not found")
    return {"message": "Deleted"}

# --- Hypothesis Collection ---
@api_router.get("/hypotheses")
async def get_all_hypotheses(request: Request):
    user = await get_current_user(request)
    cursor = db.analyses.find({"user_id": str(user["_id"])}, {"_id": 0, "id": 1, "title": 1, "hypotheses": 1, "created_at": 1}).sort("created_at", -1).limit(50)
    analyses = await cursor.to_list(50)
    all_hyps = []
    for a in analyses:
        for h in a.get("hypotheses", []):
            h["analysis_id"] = a["id"]
            h["analysis_title"] = a.get("title", "")
            all_hyps.append(h)
    return all_hyps

# --- Query Collection ---
@api_router.get("/queries")
async def get_all_queries(request: Request, platform: Optional[str] = None):
    user = await get_current_user(request)
    cursor = db.analyses.find({"user_id": str(user["_id"])}, {"_id": 0, "id": 1, "title": 1, "queries": 1, "created_at": 1}).sort("created_at", -1).limit(50)
    analyses = await cursor.to_list(50)
    all_queries = []
    for a in analyses:
        for q in a.get("queries", []):
            if platform and q["platform"] != platform:
                continue
            q["analysis_id"] = a["id"]
            q["analysis_title"] = a.get("title", "")
            all_queries.append(q)
    return all_queries

# --- Hypothesis Tagging ---
class TagReq(BaseModel):
    tags: List[str]

@api_router.put("/analysis/{analysis_id}/hypothesis/{hyp_id}/tags")
async def update_hypothesis_tags(analysis_id: str, hyp_id: str, req: TagReq, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    for i, h in enumerate(doc.get("hypotheses", [])):
        if h["id"] == hyp_id:
            clean_tags = list(set(t.strip().lower() for t in req.tags if t.strip()))
            await db.analyses.update_one({"id": analysis_id}, {"$set": {f"hypotheses.{i}.tags": clean_tags}})
            return {"tags": clean_tags}
    raise HTTPException(404, "Hypothesis not found")

@api_router.get("/tags")
async def get_all_tags(request: Request):
    user = await get_current_user(request)
    cursor = db.analyses.find({"user_id": str(user["_id"])}, {"_id": 0, "hypotheses.tags": 1})
    analyses = await cursor.to_list(200)
    all_tags = set()
    for a in analyses:
        for h in a.get("hypotheses", []):
            for t in h.get("tags", []):
                all_tags.add(t)
    return sorted(all_tags)

# --- LLM Validation ---
@api_router.post("/analysis/{analysis_id}/validate/{hyp_id}")
async def validate_hypothesis(analysis_id: str, hyp_id: str, req: ValidateHypReq, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    hyp = None
    hyp_idx = -1
    for i, h in enumerate(doc.get("hypotheses", [])):
        if h["id"] == hyp_id:
            hyp = h
            hyp_idx = i
            break
    if not hyp:
        raise HTTPException(404, "Hypothesis not found")
    sigma_q = get_behavioral_queries([hyp["technique_id"]], "sigma")
    kql_q = get_behavioral_queries([hyp["technique_id"]], "kql")
    article_text = doc.get("text_full", doc.get("text_preview", ""))
    prompt = f"""You are a senior threat hunter. Validate whether the hypothesis and queries accurately match the article behaviors.

ARTICLE TITLE: {doc.get('title', '')}
ARTICLE TEXT:
{article_text[:2000]}

HYPOTHESIS ({hyp['technique_id']} - {hyp['technique_name']} - {hyp['tactic']}):
{hyp['text']}

SIGMA QUERY:
{sigma_q[0]['query'][:600] if sigma_q else 'No anchor available'}

KQL QUERY:
{kql_q[0]['query'][:600] if kql_q else 'No anchor available'}

Return ONLY valid JSON:
{{"hypothesis_correct": "Yes/No/Partially", "queries_correct": "Yes/No/Partially", "validation_score": 0.0, "feedback": "one sentence"}}"""

    validation = {"status": "Failed", "score": 0.0, "feedback": "Validation failed", "hypothesis_correct": "Unknown", "queries_correct": "Unknown"}
    provider = req.provider or "openai"
    try:
        if provider == "openai":
            from emergentintegrations.llm.chat import LlmChat, UserMessage
            chat = LlmChat(api_key=os.environ.get("EMERGENT_LLM_KEY", ""), session_id=str(uuid.uuid4()), system_message="You are a senior threat hunter.")
            chat.with_model("openai", "gpt-4o")
            resp_text = await chat.send_message(UserMessage(text=prompt))
        elif provider == "openrouter":
            or_key = req.openrouter_key
            if not or_key:
                user_doc = await db.users.find_one({"_id": ObjectId(user["_id"])})
                or_key = (user_doc or {}).get("settings", {}).get("openrouter_key", "")
            if not or_key:
                raise HTTPException(400, "OpenRouter API key not configured. Go to Settings.")
            model = req.openrouter_model or "openai/gpt-oss-120b:free"
            resp = requests.post("https://openrouter.ai/api/v1/chat/completions", headers={"Authorization": f"Bearer {or_key}", "Content-Type": "application/json"}, json={"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2, "max_tokens": 300}, timeout=60)
            resp.raise_for_status()
            resp_text = resp.json()["choices"][0]["message"]["content"]
        else:
            raise HTTPException(400, "Invalid provider")
        m = re.search(r"\{.*\}", resp_text, re.DOTALL)
        if m:
            d = json.loads(m.group(0))
            validation = {"status": "Validated", "score": float(d.get("validation_score", 0.5)), "feedback": d.get("feedback", ""), "hypothesis_correct": d.get("hypothesis_correct", "Unknown"), "queries_correct": d.get("queries_correct", "Unknown")}
    except Exception as e:
        logger.error(f"LLM validation error: {e}")
        validation["feedback"] = str(e)[:200]

    await db.analyses.update_one({"id": analysis_id}, {"$set": {f"hypotheses.{hyp_idx}.llm_validation": validation}})
    return validation

# --- Bulk LLM Validation ---
@api_router.post("/analysis/{analysis_id}/validate-all")
async def validate_all_hypotheses(analysis_id: str, req: ValidateHypReq, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    article_text = doc.get("text_full", doc.get("text_preview", ""))
    results = []
    provider = req.provider or "openai"
    or_key = None
    if provider == "openrouter":
        or_key = req.openrouter_key
        if not or_key:
            user_doc = await db.users.find_one({"_id": ObjectId(user["_id"])})
            or_key = (user_doc or {}).get("settings", {}).get("openrouter_key", "")
        if not or_key:
            raise HTTPException(400, "OpenRouter API key not configured. Go to Settings.")
    for i, hyp in enumerate(doc.get("hypotheses", [])):
        if hyp.get("llm_validation"):
            results.append({"id": hyp["id"], "validation": hyp["llm_validation"], "skipped": True})
            continue
        sigma_q = get_behavioral_queries([hyp["technique_id"]], "sigma")
        kql_q = get_behavioral_queries([hyp["technique_id"]], "kql")
        prompt = f"""You are a senior threat hunter. Validate whether the hypothesis and queries accurately match the article behaviors.

ARTICLE TITLE: {doc.get('title', '')}
ARTICLE TEXT:
{article_text[:2000]}

HYPOTHESIS ({hyp['technique_id']} - {hyp['technique_name']} - {hyp['tactic']}):
{hyp['text']}

SIGMA QUERY:
{sigma_q[0]['query'][:600] if sigma_q else 'No anchor available'}

KQL QUERY:
{kql_q[0]['query'][:600] if kql_q else 'No anchor available'}

Return ONLY valid JSON:
{{"hypothesis_correct": "Yes/No/Partially", "queries_correct": "Yes/No/Partially", "validation_score": 0.0, "feedback": "one sentence"}}"""

        validation = {"status": "Failed", "score": 0.0, "feedback": "Validation failed", "hypothesis_correct": "Unknown", "queries_correct": "Unknown"}
        try:
            if provider == "openai":
                from emergentintegrations.llm.chat import LlmChat, UserMessage
                chat = LlmChat(api_key=os.environ.get("EMERGENT_LLM_KEY", ""), session_id=str(uuid.uuid4()), system_message="You are a senior threat hunter.")
                chat.with_model("openai", "gpt-4o")
                resp_text = await chat.send_message(UserMessage(text=prompt))
            else:
                model = req.openrouter_model or "openai/gpt-oss-120b:free"
                resp = requests.post("https://openrouter.ai/api/v1/chat/completions", headers={"Authorization": f"Bearer {or_key}", "Content-Type": "application/json"}, json={"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2, "max_tokens": 300}, timeout=60)
                resp.raise_for_status()
                resp_text = resp.json()["choices"][0]["message"]["content"]
            m = re.search(r"\{.*\}", resp_text, re.DOTALL)
            if m:
                d = json.loads(m.group(0))
                validation = {"status": "Validated", "score": float(d.get("validation_score", 0.5)), "feedback": d.get("feedback", ""), "hypothesis_correct": d.get("hypothesis_correct", "Unknown"), "queries_correct": d.get("queries_correct", "Unknown")}
        except Exception as e:
            logger.error(f"Bulk validation error for {hyp['id']}: {e}")
            validation["feedback"] = str(e)[:200]
        await db.analyses.update_one({"id": analysis_id}, {"$set": {f"hypotheses.{i}.llm_validation": validation}})
        results.append({"id": hyp["id"], "validation": validation, "skipped": False})
        await asyncio.sleep(0.5)
    return {"results": results, "total": len(results), "validated": sum(1 for r in results if not r.get("skipped"))}

# --- Dashboard Stats ---
@api_router.get("/dashboard/stats")
async def get_dashboard_stats(request: Request):
    user = await get_current_user(request)
    uid = str(user["_id"])
    cursor = db.analyses.find({"user_id": uid}, {"_id": 0, "text_full": 0, "text_preview": 0})
    analyses = await cursor.to_list(200)
    total_analyses = len(analyses)
    total_hypotheses = 0
    validated_hypotheses = 0
    total_queries = 0
    total_ttps = 0
    tactic_counts = {}
    confidence_counts = {"High": 0, "Medium": 0, "Low": 0}
    platform_counts = {"sigma": 0, "kql": 0, "crowdstrike": 0, "sentinelone": 0}
    avg_llm_scores = []
    ttp_freq = {}
    recent_analyses = []
    all_ioc_counts = {"ipv4": 0, "domain": 0, "url": 0, "md5": 0, "sha256": 0, "email": 0, "cve": 0, "mitre_tid": 0, "reg_key": 0}
    entity_counts = {"malware_tool": set(), "threat_actor": set()}

    for a in analyses:
        nlp = a.get("nlp_results", {})
        hyps = a.get("hypotheses", [])
        queries = a.get("queries", [])
        total_hypotheses += len(hyps)
        total_queries += len(queries)
        total_ttps += len(nlp.get("tfidf_ttps", []))
        for ttp_pair in nlp.get("tfidf_ttps", []):
            tid = ttp_pair[0]
            ttp_freq[tid] = ttp_freq.get(tid, 0) + 1
        for h in hyps:
            confidence_counts[h.get("confidence", "Low")] = confidence_counts.get(h.get("confidence", "Low"), 0) + 1
            tactic_counts[h.get("tactic", "Unknown")] = tactic_counts.get(h.get("tactic", "Unknown"), 0) + 1
            if h.get("llm_validation"):
                validated_hypotheses += 1
                if h["llm_validation"].get("score") is not None:
                    avg_llm_scores.append(h["llm_validation"]["score"])
        for q in queries:
            p = q.get("platform", "")
            if p in platform_counts:
                platform_counts[p] += 1
        for ioc_type, items in nlp.get("iocs", {}).items():
            if ioc_type in all_ioc_counts:
                all_ioc_counts[ioc_type] += len(items)
        for ent_type, items in nlp.get("entities", {}).items():
            if ent_type in entity_counts:
                entity_counts[ent_type].update(items)
        recent_analyses.append({"id": a["id"], "title": a.get("title", ""), "created_at": a.get("created_at", ""), "ttp_count": len(nlp.get("tfidf_ttps", [])), "hyp_count": len(hyps), "query_count": len(queries)})

    recent_analyses.sort(key=lambda x: x["created_at"], reverse=True)
    top_ttps = sorted(ttp_freq.items(), key=lambda x: x[1], reverse=True)[:10]

    return {
        "total_analyses": total_analyses,
        "total_hypotheses": total_hypotheses,
        "validated_hypotheses": validated_hypotheses,
        "total_queries": total_queries,
        "total_ttps": total_ttps,
        "avg_llm_score": round(sum(avg_llm_scores) / len(avg_llm_scores), 3) if avg_llm_scores else 0,
        "tactic_distribution": tactic_counts,
        "confidence_distribution": confidence_counts,
        "platform_distribution": platform_counts,
        "top_ttps": [{"id": t[0], "name": MITRE_NAMES.get(t[0], (t[0], ""))[0], "count": t[1]} for t in top_ttps],
        "ioc_counts": {k: v for k, v in all_ioc_counts.items() if v > 0},
        "entities": {"malware_tool": list(entity_counts["malware_tool"]), "threat_actor": list(entity_counts["threat_actor"])},
        "recent_analyses": recent_analyses[:5],
    }

# --- Image OCR ---
@api_router.post("/analysis/ocr")
async def extract_text_from_image(request: Request, file: UploadFile = File(...)):
    await get_current_user(request)
    if not OCR_OK:
        raise HTTPException(500, "OCR not available. pytesseract or Pillow not installed.")
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(400, "File must be an image (PNG, JPG, etc.)")
    try:
        contents = await file.read()
        image = Image.open(io.BytesIO(contents))
        text = pytesseract.image_to_string(image)
        text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
        if len(text) < 20:
            raise HTTPException(400, "Could not extract meaningful text from image. Try a clearer screenshot.")
        return {"text": text, "char_count": len(text), "filename": file.filename}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, f"OCR processing failed: {str(e)[:200]}")

# --- Settings ---
@api_router.get("/settings")
async def get_settings(request: Request):
    user = await get_current_user(request)
    user_doc = await db.users.find_one({"_id": ObjectId(user["_id"])})
    settings = (user_doc or {}).get("settings", {"provider": "openai", "openrouter_key": "", "openrouter_model": "openai/gpt-oss-120b:free"})
    if settings.get("openrouter_key"):
        key = settings["openrouter_key"]
        settings["openrouter_key"] = key[:8] + "..." + key[-4:] if len(key) > 12 else "***"
    return settings

@api_router.put("/settings")
async def update_settings(req: LLMSettingsReq, request: Request):
    user = await get_current_user(request)
    update = {"settings.provider": req.provider}
    if req.openrouter_key and not req.openrouter_key.endswith("..."):
        update["settings.openrouter_key"] = req.openrouter_key
    if req.openrouter_model:
        update["settings.openrouter_model"] = req.openrouter_model
    await db.users.update_one({"_id": ObjectId(user["_id"])}, {"$set": update})
    return {"message": "Settings updated"}

# --- Export ---
@api_router.get("/export/{analysis_id}/excel")
async def export_excel(analysis_id: str, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    if not EXCEL_OK:
        raise HTTPException(500, "Excel export not available")
    hyp_rows = []
    for h in doc.get("hypotheses", []):
        sigma_q = get_behavioral_queries([h["technique_id"]], "sigma")
        kql_q = get_behavioral_queries([h["technique_id"]], "kql")
        cs_q = get_behavioral_queries([h["technique_id"]], "crowdstrike")
        s1_q = get_behavioral_queries([h["technique_id"]], "sentinelone")
        v = h.get("llm_validation") or {}
        hyp_rows.append({
            "ID": h["id"], "Hypothesis": h["text"], "Tactic": h["tactic"],
            "Technique": h["technique_id"], "Name": h["technique_name"],
            "Confidence": h["confidence"], "Score": h["confidence_score"],
            "LLM Status": v.get("status", "Not Validated"), "LLM Score": v.get("score", ""),
            "LLM Feedback": v.get("feedback", ""),
            "Sigma Query": sigma_q[0]["query"] if sigma_q else "N/A",
            "KQL Query": kql_q[0]["query"] if kql_q else "N/A",
            "CrowdStrike Query": cs_q[0]["query"] if cs_q else "N/A",
            "SentinelOne Query": s1_q[0]["query"] if s1_q else "N/A",
        })
    nlp = doc.get("nlp_results", {})
    ttp_rows = [{"Technique": t[0], "TF-IDF Score": t[1], "Name": MITRE_NAMES.get(t[0], (t[0], ""))[0], "Tactic": MITRE_NAMES.get(t[0], ("", t[0]))[1]} for t in nlp.get("tfidf_ttps", [])]
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        pd.DataFrame(hyp_rows).to_excel(writer, sheet_name="Hypotheses & Queries", index=False)
        pd.DataFrame(ttp_rows).to_excel(writer, sheet_name="TTP Analysis", index=False)
        for sn, ws in writer.sheets.items():
            for col_cells in ws.columns:
                max_w = max((len(str(cell.value or "")) for cell in col_cells), default=10)
                ws.column_dimensions[col_cells[0].column_letter].width = min(max_w + 2, 80)
    buf.seek(0)
    filename = f"th_agent_{analysis_id[:8]}.xlsx"
    return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": f"attachment; filename={filename}"})

@api_router.get("/export/{analysis_id}/csv")
async def export_csv(analysis_id: str, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    rows = []
    for h in doc.get("hypotheses", []):
        v = h.get("llm_validation") or {}
        rows.append({"ID": h["id"], "Hypothesis": h["text"], "Tactic": h["tactic"], "Technique": h["technique_id"], "Name": h["technique_name"], "Confidence": h["confidence"], "Score": h["confidence_score"], "LLM Status": v.get("status", "N/A")})
    buf = io.StringIO()
    if rows:
        import csv
        writer = csv.DictWriter(buf, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(io.BytesIO(buf.getvalue().encode()), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=th_agent_{analysis_id[:8]}.csv"})

# --- Health ---
@api_router.get("/")
async def root():
    return {"message": "TH-Agent v3 API", "status": "running"}

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

async def seed_admin():
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@example.com")
    admin_password = os.environ.get("ADMIN_PASSWORD", "admin123")
    existing = await db.users.find_one({"email": admin_email})
    if not existing:
        await db.users.insert_one({"email": admin_email, "password_hash": hash_password(admin_password), "name": "Admin", "role": "admin", "created_at": datetime.now(timezone.utc).isoformat(), "settings": {"provider": "openai", "openrouter_key": None, "openrouter_model": "openai/gpt-oss-120b:free"}})
        logger.info(f"Admin seeded: {admin_email}")
    elif not verify_password(admin_password, existing["password_hash"]):
        await db.users.update_one({"email": admin_email}, {"$set": {"password_hash": hash_password(admin_password)}})
        logger.info("Admin password updated")
    creds_path = Path("/app/memory/test_credentials.md")
    creds_path.parent.mkdir(parents=True, exist_ok=True)
    creds_path.write_text(f"# Test Credentials\n\n## Admin\n- Email: {admin_email}\n- Password: {admin_password}\n- Role: admin\n\n## Auth Endpoints\n- POST /api/auth/register\n- POST /api/auth/login\n- POST /api/auth/logout\n- GET /api/auth/me\n- POST /api/auth/refresh\n")

@app.on_event("startup")
async def startup():
    await seed_admin()
    await db.users.create_index("email", unique=True)
    await db.login_attempts.create_index("identifier")
    await db.analyses.create_index([("user_id", 1), ("created_at", -1)])
    logger.info("TH-Agent v3 API started")

@app.on_event("shutdown")
async def shutdown():
    client.close()
