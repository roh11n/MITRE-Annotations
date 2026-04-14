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
async def _fetch_with_httpx(url):
    """Fast path: fetch with httpx for normal sites."""
    import httpx
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ]
    for attempt in range(3):
        try:
            h = {"User-Agent": user_agents[attempt], "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9", "Accept-Encoding": "gzip, deflate", "Referer": "https://www.google.com/", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site", "Cache-Control": "max-age=0"}
            async with httpx.AsyncClient(follow_redirects=True, verify=attempt < 2, timeout=httpx.Timeout(45.0, connect=15.0)) as client:
                resp = await client.get(url, headers=h)
                if resp.status_code in (403, 202, 503) and attempt < 2:
                    await asyncio.sleep(2)
                    continue
                resp.raise_for_status()
                return resp.text
        except Exception:
            if attempt < 2:
                await asyncio.sleep(1)
    return None

async def _fetch_with_playwright(url):
    """Fallback: use headless browser for bot-protected sites."""
    try:
        import os as _os
        _os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", "/pw-browsers")
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
            ctx = await browser.new_context(user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
            page = await ctx.new_page()
            await page.goto(url, wait_until="networkidle", timeout=50000)
            await page.wait_for_timeout(6000)
            title = await page.title()
            # Detect CAPTCHA/challenge pages
            if any(kw in title.lower() for kw in ["challenge", "robot", "captcha", "verify", "checking"]):
                await browser.close()
                return None
            html = await page.content()
            await browser.close()
            return html
    except Exception as e:
        logger.error(f"Playwright fetch failed: {e}")
        return None

def _extract_content(html):
    """Extract title and text from HTML."""
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    title = "Untitled"
    og = soup.find("meta", property="og:title")
    if og and og.get("content"):
        title = og["content"].strip()
    else:
        for t in [soup.find("meta", attrs={"name": "title"}), soup.find("h1"), soup.find("title")]:
            if t:
                title = (t.get("content") if t.name == "meta" else t.get_text(strip=True)) or title
                if title != "Untitled":
                    break
    for tag in soup(["script", "style", "nav", "footer", "header", "aside", "noscript", "iframe", "svg"]):
        tag.decompose()
    content = None
    for sel in ["article", '[role="main"]', ".post-content", ".entry-content", ".article-content",
                ".td-post-content", ".tdb_single_content", ".blog-content", ".content-body",
                "main", ".main-content", "#content", '[class*="article"]', '[class*="post-body"]']:
        content = soup.select_one(sel)
        if content and len(content.get_text()) > 500:
            break
    text = content.get_text(separator="\n", strip=True) if content else ""
    if len(text) < 200:
        text = "\n".join(p.get_text(strip=True) for p in soup.find_all("p") if len(p.get_text(strip=True)) > 30)
    if len(text) < 200:
        body = soup.find("body")
        if body:
            text = body.get_text(separator="\n", strip=True)
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return title[:200], text[:50000]

@api_router.post("/analysis/ingest-url")
async def ingest_url(req: IngestURLReq, request: Request):
    await get_current_user(request)
    if not BS4_OK:
        raise HTTPException(500, "BeautifulSoup not available")
    # Try fast httpx first
    html = await _fetch_with_httpx(req.url)
    title, text = ("", "") if not html else _extract_content(html)
    # If httpx failed or content too short, try Playwright
    if len(text) < 100:
        logger.info(f"httpx got {len(text)} chars, trying Playwright for {req.url}")
        html = await _fetch_with_playwright(req.url)
        if html:
            title, text = _extract_content(html)
    if len(text) < 100:
        raise HTTPException(400, "This site uses CAPTCHA/bot protection that cannot be bypassed automatically. Please open the article in your browser, copy the text, and paste it in the 'Paste Text' tab.")
    return {"title": title, "text": text, "url": req.url}

# --- Analysis Pipeline ---
async def llm_generate_analysis(text, nlp_results, title):
    """Use LLM to generate contextual hypotheses with embedded detection queries."""
    ttps_str = ", ".join(f"{t[0]} (score:{t[1]})" for t in nlp_results.get("tfidf_ttps", [])[:12])
    behaviors_str = "\n".join(f"- {b}" for b in nlp_results.get("behaviors", [])[:10])
    entities = nlp_results.get("entities", {})
    ents_str = ""
    if entities.get("malware_tool"):
        ents_str += f"Malware/Tools: {', '.join(entities['malware_tool'])}\n"
    if entities.get("threat_actor"):
        ents_str += f"Threat Actors: {', '.join(entities['threat_actor'])}\n"
    cats = list(nlp_results.get("categories", {}).keys())[:6]
    iocs = nlp_results.get("iocs", {})
    iocs_str = ""
    for itype, items in iocs.items():
        if items:
            iocs_str += f"  {itype}: {', '.join(items[:5])}\n"

    prompt = f"""You are a senior detection engineer and threat hunter. Analyze this threat intelligence report and produce hunting hypotheses with high-quality, behavior-based detection queries.

ARTICLE TITLE: {title}

ARTICLE TEXT:
{text[:5000]}

NLP-EXTRACTED CONTEXT:
- MITRE ATT&CK TTPs: {ttps_str or 'None'}
- Attack categories: {', '.join(cats) if cats else 'None'}
- Key behaviors:
{behaviors_str or '  None'}
{ents_str}- IOCs:
{iocs_str or '  None'}

## CORE RULES (MUST FOLLOW)

### DEDUPLICATION
- Do NOT create duplicate or overlapping hypotheses
- Merge truly identical behaviors into one hypothesis
- But SEPARATE hypotheses for different attack stages even if they use similar tools

### HYPOTHESIS COUNT (CRITICAL — GENERATE MORE)
- Minimum: 3 hypotheses even for simple articles
- For detailed articles: generate 6-12 hypotheses
- Rule: ONE hypothesis per DISTINCT attacker behavior or technique observed
- Each MITRE technique mentioned = its own hypothesis
- Different attack phases = separate hypotheses even if same tool is used

Examples of SEPARATE hypotheses (do NOT merge these):
- Initial access exploitation → separate hypothesis
- Web shell deployment → separate hypothesis
- Encoded PowerShell execution → separate hypothesis
- Tool download via certutil/bitsadmin → separate hypothesis
- Credential dumping → separate hypothesis
- Lateral movement via SMB → separate hypothesis
- Lateral movement via PsExec → separate hypothesis (different from SMB)
- Scheduled task persistence → separate hypothesis
- Registry persistence → separate hypothesis (different from schtasks)
- Security tool disabling → separate hypothesis
- Shadow copy deletion → separate hypothesis
- Data staging/collection → separate hypothesis
- Data exfiltration → separate hypothesis
- Ransomware deployment/encryption → separate hypothesis
- C2 beaconing/communication → separate hypothesis
- Process injection → separate hypothesis
- LOLBin abuse → separate hypothesis
- DNS tunneling → separate hypothesis
- Account creation → separate hypothesis
- Privilege escalation → separate hypothesis

Count the distinct behaviors in the article above and generate AT LEAST that many hypotheses. Each must be valid, testable, and have actionable detection queries.

### HYPOTHESIS STRUCTURE
Each hypothesis MUST have:
- "title": Concise descriptive title
- "description": What specifically to hunt for — include process names, paths, command-line patterns, network behaviors. Must be actionable enough for a SOC analyst to test immediately.
- "why_it_matters": Detection logic reasoning — WHY this behavior is suspicious, what attack stage it indicates, and what it means if found
- "tactic": MITRE ATT&CK tactic
- "technique_ids": Array of relevant MITRE technique IDs

### QUERY GENERATION RULES (CRITICAL)

AVOID:
- Hardcoded exact filenames only (attackers rename binaries)
- Overfitting to specific IOCs
- Generic queries that match everything

MUST INCLUDE:
- Wildcards (e.g., *.exe, *.dll, *\\\\Temp\\\\*)
- Behavior-based detection patterns
- Parent-child process relationships where applicable
- Command-line argument patterns (not exact strings)
- Suspicious paths: Temp, AppData, ProgramData, Public, Downloads
- LOLBins usage patterns
- Registry key patterns where applicable
- Network indicators where applicable

DETECTION ENGINEERING MINDSET:
- Attackers CAN rename binaries → detect by behavior not filename
- Focus on execution patterns, suspicious arguments, abnormal parent processes, rare execution paths
- Use wildcards and has_any/contains patterns

BAD EXAMPLE (DO NOT DO THIS):
  ProcessCommandLine == "powershell -enc ABCdef123..."

GOOD EXAMPLE:
  FileName in~ ("powershell.exe","pwsh.exe")
  | where ProcessCommandLine has_any ("-enc","-EncodedCommand","FromBase64String","-nop","-w hidden")

### QUERY FORMAT REQUIREMENTS (6 PLATFORMS)

1. **Sigma**: Full YAML with title, logsource (category, product), detection (selection with wildcards, condition), level, description
2. **KQL** (MDE): DeviceProcessEvents/DeviceNetworkEvents/DeviceRegistryEvents tables. Use has_any, contains, matches regex, in~. Include project and order by.
3. **CrowdStrike LogScale**: #event_simpleName= syntax, regex /pattern/i, wildcard *, table() output, sort()
4. **SentinelOne Power Query** — USE ONLY THESE CORRECT FIELDS:
   Process: src.process.name, src.process.cmdline, src.process.image.path, src.process.user, src.process.parent.name, src.process.parent.image.path, src.process.pid, tgt.process.cmdline, tgt.process.uid, tgt.process.user
   File: tgt.file.path, tgt.file.oldPath, tgt.file.size
   Network: src.ip.address, dst.ip.address, dst.port.number, event.network.direction, event.network.protocolName
   Registry: registry.keyPath, registry.value
   DNS: event.dns.request, event.dns.response
   Metadata: endpoint.name, endpoint.os, event.type, event.category, event.time, site.name
   Task: task.name, task.path
   Script: cmdScript.content
   OPERATORS (pipe-based): columns, filter, sort, limit, group, join, let, parse, union, lookup
   Example: event.type = "Process Creation" | filter src.process.image.path contains "powershell" AND tgt.process.cmdline contains "-enc" | columns endpoint.name, event.time, src.process.name, tgt.process.cmdline, src.process.parent.name | sort -event.time | limit 500
5. **Google SecOps (Chronicle SIEM)** — UDM search:
   Process: target.process.command_line, target.process.file.full_path, target.process.file.sha256, principal.process.command_line, principal.process.file.full_path
   Network: target.ip, target.port, principal.ip, network.dns.questions.name
   Metadata: metadata.event_type (PROCESS_LAUNCH, NETWORK_CONNECTION, FILE_CREATION, REGISTRY_MODIFICATION), metadata.product_name
   User: principal.user.userid, target.user.userid
   Example: metadata.event_type = "PROCESS_LAUNCH" AND target.process.file.full_path = /.*powershell.*/ AND target.process.command_line = /.*-enc.*|.*EncodedCommand.*/
6. **Palo Alto XDR XQL**:
   Dataset: dataset = xdr_data
   Process: action_process_image_name, action_process_image_path, action_process_command_line, actor_process_image_name, actor_process_image_path, actor_process_command_line
   File: action_file_name, action_file_path
   Network: action_remote_ip, action_remote_port, dst_action_external_hostname
   Registry: action_registry_key_name, action_registry_value_name, action_registry_data
   Metadata: agent_hostname, agent_os_type, _time, event_type (PROCESS, NETWORK, FILE, REGISTRY)
   Operators: filter, fields, comp, alter, sort, limit, dedup, union
   Example: dataset = xdr_data | filter event_type = PROCESS and action_process_image_name ~= "powershell" | filter action_process_command_line contains "-enc" | fields agent_hostname, actor_process_image_path, action_process_command_line, _time | sort desc _time | limit 500

Return ONLY valid JSON (no markdown fences):
{{
  "hypotheses": [
    {{
      "title": "Descriptive hunt title",
      "description": "Detailed description of what to hunt for",
      "why_it_matters": "Detection reasoning",
      "tactic": "MITRE Tactic Name",
      "technique_ids": ["T1059.001"],
      "confidence": "High/Medium/Low",
      "confidence_score": 0.85,
      "tags": ["relevant-tag"],
      "queries": {{
        "sigma": "Full Sigma YAML rule",
        "kql": "Full KQL query for MDE",
        "crowdstrike": "Full CrowdStrike LogScale query",
        "sentinelone": "Full SentinelOne Power Query using CORRECT fields above",
        "google_secops": "Full Google SecOps Chronicle UDM query",
        "paloalto_xql": "Full Palo Alto XDR XQL query"
      }}
    }}
  ]
}}"""

    models_to_try = [
        ("openai", "gpt-4o"),
        ("anthropic", "claude-4-sonnet-20250514"),
    ]

    for provider, model in models_to_try:
        try:
            from emergentintegrations.llm.chat import LlmChat, UserMessage
            chat = LlmChat(
                api_key=os.environ.get("EMERGENT_LLM_KEY", ""),
                session_id=str(uuid.uuid4()),
                system_message="You are a senior detection engineer. Produce precise hunting hypotheses with behavior-based detection queries. Return ONLY valid JSON. Escape backslashes properly in JSON strings."
            )
            chat.with_model(provider, model)
            logger.info(f"Generating hypotheses with {provider}/{model}")
            resp_text = await chat.send_message(UserMessage(text=prompt))

            cleaned = resp_text.strip()
            if cleaned.startswith("```"):
                cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
                cleaned = re.sub(r"\s*```$", "", cleaned)
            cleaned = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', cleaned)
            m = re.search(r"\{.*\}", cleaned, re.DOTALL)
            if m:
                try:
                    data = json.loads(m.group(0))
                except json.JSONDecodeError:
                    raw = m.group(0)
                    raw = raw.replace('\\\n', '\\n').replace('\\\t', '\\t')
                    raw = re.sub(r'\\(?!["\\/bfnrtu{}])', r'\\\\', raw)
                    data = json.loads(raw)
                hyps = data.get("hypotheses", [])
                if hyps and len(hyps) > 0:
                    logger.info(f"Generated {len(hyps)} hypotheses via {provider}/{model}")
                    return hyps, f"{provider}/{model}"
        except Exception as e:
            err_str = str(e)
            logger.error(f"LLM generation failed with {provider}/{model}: {err_str}")
            if "budget" in err_str.lower() or "exceeded" in err_str.lower():
                raise HTTPException(402, "LLM API budget exceeded. Please go to Profile > Universal Key > Add Balance to top up your Emergent LLM key.")
            continue

    return None, None


def build_hypotheses_from_llm(llm_hyps, nlp_ttps):
    """Structure LLM hypotheses with embedded queries and NLP TTP tagging."""
    hypotheses = []
    ttp_set = {t[0] for t in nlp_ttps}
    seen_titles = set()
    for i, h in enumerate(llm_hyps):
        title = h.get("title", f"Hypothesis {i+1}")
        title_key = title.lower().strip()
        if title_key in seen_titles:
            continue
        seen_titles.add(title_key)
        technique_ids = h.get("technique_ids", [])
        if not technique_ids and nlp_ttps:
            technique_ids = [nlp_ttps[min(i, len(nlp_ttps) - 1)][0]]
        primary_tid = technique_ids[0] if technique_ids else "T0000"
        name, tactic_fallback = MITRE_NAMES.get(primary_tid, (primary_tid, h.get("tactic", "Unknown")))
        tactic = h.get("tactic", tactic_fallback)
        tags = list(set(h.get("tags", [])))
        for tid in technique_ids:
            if tid in ttp_set:
                tags.append("nlp-confirmed")
                break
        # Embed queries directly in hypothesis
        raw_queries = h.get("queries", {})
        queries = {}
        for platform in ["sigma", "kql", "crowdstrike", "sentinelone", "google_secops", "paloalto_xql"]:
            q = raw_queries.get(platform, "")
            if q and q.strip():
                queries[platform] = q.strip()
        hyp_id = f"llm_{primary_tid}_{i}"
        hypotheses.append({
            "id": hyp_id,
            "title": title,
            "text": h.get("description", h.get("text", "")),
            "why_it_matters": h.get("why_it_matters", ""),
            "tactic": tactic,
            "technique_id": primary_tid,
            "technique_ids": technique_ids,
            "technique_name": name,
            "confidence": h.get("confidence", "Medium"),
            "confidence_score": float(h.get("confidence_score", 0.5)),
            "tags": list(set(tags)),
            "queries": queries,
            "llm_validation": None,
            "source": "llm",
        })
    hypotheses.sort(key=lambda x: x["confidence_score"], reverse=True)
    return hypotheses


def flatten_queries_from_hypotheses(hypotheses):
    """Build flat query list from hypothesis-embedded queries for collection views."""
    queries = []
    for h in hypotheses:
        for platform, query_text in h.get("queries", {}).items():
            queries.append({
                "technique_id": h["technique_id"],
                "technique_name": h.get("technique_name", ""),
                "tactic": h.get("tactic", ""),
                "platform": platform,
                "query": query_text,
                "hypothesis_id": h["id"],
                "hypothesis_title": h.get("title", ""),
                "source": "llm",
            })
    return queries


@api_router.post("/analysis/run")
async def run_analysis(req: AnalyzeReq, request: Request):
    user = await get_current_user(request)
    nlp_results = run_full_analysis(req.text)

    llm_hyps, model_used = await llm_generate_analysis(req.text, nlp_results, req.title)

    if llm_hyps and len(llm_hyps) > 0:
        hypotheses = build_hypotheses_from_llm(llm_hyps, nlp_results["tfidf_ttps"])
        queries = flatten_queries_from_hypotheses(hypotheses)
        gen_source = "llm"
        gen_model = model_used or "unknown"
    else:
        hypotheses = generate_hypotheses(nlp_results["tfidf_ttps"], nlp_results["categories"])
        for h in hypotheses:
            h["tags"] = []
            h["title"] = f"{h['technique_name']} ({h['technique_id']})"
            h["technique_ids"] = [h["technique_id"]]
            h["queries"] = {}
            h["why_it_matters"] = ""
            h["source"] = "template"
        queries = []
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

# --- Email Report ---
class EmailReportReq(BaseModel):
    recipient_email: str
    analysis_id: str

def _build_email_html(doc):
    """Build a professional HTML email from analysis data."""
    title = doc.get("title", "Threat Hunt Report")
    model = doc.get("generation_model", "")
    hyps = doc.get("hypotheses", [])
    nlp = doc.get("nlp_results", {})
    rows = ""
    for i, h in enumerate(hyps, 1):
        tids = ", ".join(h.get("technique_ids", [h.get("technique_id", "")]))
        tags_html = " ".join(f'<span style="background:#1a3a5c;color:#60a5fa;padding:2px 6px;border-radius:3px;font-size:11px;margin-right:4px;">{t}</span>' for t in h.get("tags", []))
        queries_html = ""
        for p, q in h.get("queries", {}).items():
            plabel = {"sigma": "Sigma", "kql": "KQL / MDE", "crowdstrike": "CrowdStrike LogScale", "sentinelone": "SentinelOne PQ", "google_secops": "Google SecOps", "paloalto_xql": "Palo Alto XQL"}.get(p, p)
            escaped = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            queries_html += f'<div style="margin-bottom:12px;"><div style="color:#60a5fa;font-size:12px;font-weight:600;margin-bottom:4px;">{plabel}</div><pre style="background:#0d1117;border:1px solid #30363d;padding:10px;border-radius:4px;color:#c9d1d9;font-size:11px;line-height:1.5;overflow-x:auto;white-space:pre-wrap;word-break:break-all;">{escaped}</pre></div>'
        why = h.get("why_it_matters", "")
        why_html = f'<div style="background:#1c1c1e;border-left:3px solid #f0ad4e;padding:8px 12px;margin:8px 0;border-radius:0 4px 4px 0;"><span style="color:#f0ad4e;font-size:11px;font-weight:600;">Detection Reasoning:</span><br/><span style="color:#adb5bd;font-size:12px;">{why}</span></div>' if why else ""
        conf_color = "#28a745" if h.get("confidence") == "High" else "#ffc107" if h.get("confidence") == "Medium" else "#dc3545"
        rows += f'''<div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:16px;margin-bottom:16px;">
<h3 style="color:#ffffff;margin:0 0 8px 0;font-size:15px;">{i}. {h.get("title","")}</h3>
<div style="margin-bottom:8px;"><span style="background:#0d1117;color:#58a6ff;padding:2px 8px;border-radius:3px;font-size:11px;margin-right:6px;">{tids}</span><span style="background:#0d1117;color:#8b949e;padding:2px 8px;border-radius:3px;font-size:11px;margin-right:6px;">{h.get("tactic","")}</span><span style="color:{conf_color};font-size:11px;font-weight:600;">{h.get("confidence","")} ({h.get("confidence_score",0):.2f})</span></div>
<p style="color:#adb5bd;font-size:13px;line-height:1.6;margin:8px 0;">{h.get("text","")}</p>
{why_html}
{f'<div style="margin:8px 0;">{tags_html}</div>' if tags_html else ""}
<div style="margin-top:12px;"><div style="color:#8b949e;font-size:12px;font-weight:600;margin-bottom:8px;border-bottom:1px solid #30363d;padding-bottom:4px;">DETECTION QUERIES</div>{queries_html}</div>
</div>'''

    iocs_html = ""
    for itype, items in nlp.get("iocs", {}).items():
        iocs_html += f'<div style="margin-bottom:8px;"><span style="color:#f0ad4e;font-size:11px;font-weight:600;text-transform:uppercase;">{itype}</span><br/><span style="color:#adb5bd;font-size:12px;font-family:monospace;">{", ".join(items[:10])}</span></div>'

    return f'''<!DOCTYPE html><html><body style="background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:0;">
<div style="max-width:800px;margin:0 auto;padding:24px;">
<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:20px;">
<h1 style="color:#ffffff;margin:0 0 4px 0;font-size:20px;">TH-Agent v3 Report</h1>
<h2 style="color:#58a6ff;margin:0 0 8px 0;font-size:16px;">{title}</h2>
<p style="color:#8b949e;font-size:12px;margin:0;">Generated by {model} | {len(hyps)} hypotheses | {doc.get("created_at","")[:10]}</p>
</div>
<h2 style="color:#ffffff;font-size:16px;margin-bottom:12px;">Hunting Hypotheses & Detection Queries</h2>
{rows}
{f'<div style="background:#161b22;border:1px solid #30363d;border-radius:6px;padding:16px;margin-top:16px;"><h3 style="color:#ffffff;font-size:14px;margin:0 0 8px 0;">IOCs</h3>{iocs_html}</div>' if iocs_html else ""}
<div style="text-align:center;padding:16px;color:#484f58;font-size:11px;">Generated by TH-Agent v3 Threat Hunting Pipeline</div>
</div></body></html>'''

@api_router.post("/analysis/{analysis_id}/email")
async def email_report(analysis_id: str, req: EmailReportReq, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    html = _build_email_html(doc)
    subject = f"TH-Agent Report: {doc.get('title', 'Threat Hunt Report')}"[:100]
    # Try Resend first
    resend_key = os.environ.get("RESEND_API_KEY", "")
    if resend_key:
        import resend
        resend.api_key = resend_key
        sender = os.environ.get("SENDER_EMAIL", "onboarding@resend.dev")
        try:
            result = await asyncio.to_thread(resend.Emails.send, {"from": sender, "to": [req.recipient_email], "subject": subject, "html": html})
            return {"status": "sent", "email_id": result.get("id", ""), "to": req.recipient_email}
        except Exception as e:
            logger.warning(f"Resend failed: {e}")
    # Fallback: Gmail SMTP
    gmail_user = os.environ.get("GMAIL_USER", "")
    gmail_pass = os.environ.get("GMAIL_APP_PASSWORD", "")
    if gmail_user and gmail_pass:
        import smtplib
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = gmail_user
            msg["To"] = req.recipient_email
            msg.attach(MIMEText(html, "html"))
            def _send():
                with smtplib.SMTP_SSL("smtp.gmail.com", 465) as s:
                    s.login(gmail_user, gmail_pass)
                    s.sendmail(gmail_user, [req.recipient_email], msg.as_string())
            await asyncio.to_thread(_send)
            return {"status": "sent", "email_id": "gmail", "to": req.recipient_email}
        except Exception as e:
            raise HTTPException(500, f"Gmail SMTP failed: {str(e)[:200]}")
    raise HTTPException(400, "Resend free tier only allows sending to your own verified email. To send to any address, either: (1) Verify a custom domain at resend.com/domains, or (2) Add GMAIL_USER and GMAIL_APP_PASSWORD to .env for Gmail SMTP. You can also use the 'Download Report' button to save and forward manually.")

@api_router.get("/analysis/{analysis_id}/report-html")
async def download_html_report(analysis_id: str, request: Request):
    user = await get_current_user(request)
    doc = await db.analyses.find_one({"id": analysis_id, "user_id": str(user["_id"])}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Analysis not found")
    html = _build_email_html(doc)
    buf = io.BytesIO(html.encode("utf-8"))
    filename = f"th_agent_report_{analysis_id[:8]}.html"
    return StreamingResponse(buf, media_type="text/html", headers={"Content-Disposition": f"attachment; filename={filename}"})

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
