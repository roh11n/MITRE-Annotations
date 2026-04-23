"""OSINT Pipeline FastAPI backend."""
from fastapi import FastAPI, APIRouter, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse, Response
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import os
import uuid
import logging
import asyncio

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

from osint.models import ScanRequest
from osint.orchestrator import Orchestrator
from osint.report import render_html
from osint.config import set_overrides
from osint.diff import compute_diff
from osint.ai_summary import generate_summary
from osint.exec_pdf import render_exec_pdf
from osint.takedown import build_takedown

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

mongo_url = os.environ["MONGO_URL"]
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ["DB_NAME"]]

app = FastAPI(title="OSINT Pipeline API")
api = APIRouter(prefix="/api")


# ── Models ──────────────────────────────────────────────
class ScanCreate(BaseModel):
    target: str
    mode: str = "domain"  # domain | website | ip | dork | shodan_search | social_monitor
    dork_queries: list[str] = Field(default_factory=list)
    known_handles: list[str] = Field(default_factory=list)
    extra_keywords: list[str] = Field(default_factory=list)
    skip_screenshots: bool = False
    skip_dorking: bool = False
    skip_directories: bool = False
    skip_ports: bool = False


class ScanStatus(BaseModel):
    id: str
    target: str
    mode: str = "domain"
    status: str  # queued | running | completed | failed
    phase: str | None = None
    progress: int = 0
    message: str | None = None
    severity: str | None = None
    risk_score: int | None = None
    created_at: str
    completed_at: str | None = None
    error: str | None = None


class SettingsIn(BaseModel):
    ipinfo_token: str | None = None
    abuseipdb_key: str | None = None
    virustotal_key: str | None = None
    otx_key: str | None = None
    shodan_key: str | None = None
    discord_webhook: str | None = None
    google_cse_id: str | None = None
    google_api_key: str | None = None
    serpapi_key: str | None = None


# ── helpers ─────────────────────────────────────────────
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _load_settings_overrides():
    doc = await db.settings.find_one({"_id": "api_keys"}, {"_id": 0})
    if doc:
        set_overrides({
            "IPINFO_TOKEN": doc.get("ipinfo_token"),
            "ABUSEIPDB_KEY": doc.get("abuseipdb_key"),
            "VIRUSTOTAL_KEY": doc.get("virustotal_key"),
            "OTX_KEY": doc.get("otx_key"),
            "SHODAN_KEY": doc.get("shodan_key"),
            "DISCORD_WEBHOOK": doc.get("discord_webhook"),
            "GOOGLE_CSE_ID": doc.get("google_cse_id"),
            "GOOGLE_API_KEY": doc.get("google_api_key"),
            "SERPAPI_KEY": doc.get("serpapi_key"),
        })


# ── Background scan runner ──────────────────────────────
async def _run_scan(scan_id: str, req: ScanRequest):
    await _load_settings_overrides()
    orch = Orchestrator(db=db)

    async def progress_cb(phase: str, pct: int, msg: str):
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {"phase": phase, "progress": pct, "message": msg}},
        )

    try:
        await db.scans.update_one(
            {"id": scan_id}, {"$set": {"status": "running", "progress": 1}}
        )
        result = await orch.run(req, progress=progress_cb)
        payload = result.model_dump(mode="json")

        # Find most-recent prior scan with same target+mode (excluding current) and diff
        prior = await db.scans.find_one(
            {"target": req.target, "mode": req.mode, "status": "completed", "id": {"$ne": scan_id}},
            sort=[("completed_at", -1)],
        )
        diff = compute_diff({"id": scan_id, "result": payload}, prior) if prior else None

        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {
                "status": "completed",
                "progress": 100,
                "phase": "done",
                "message": "Complete",
                "completed_at": now_iso(),
                "result": payload,
                "severity": result.risk.severity if result.risk else None,
                "risk_score": result.risk.risk_score if result.risk else None,
                "diff": diff,
            }},
        )
    except Exception as e:
        logger.exception("scan failed")
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {"status": "failed", "error": str(e), "completed_at": now_iso()}},
        )


# ── Routes ──────────────────────────────────────────────
@api.get("/")
async def root():
    return {"message": "OSINT Pipeline API", "status": "ok"}


@api.post("/scans", response_model=ScanStatus)
async def create_scan(body: ScanCreate):
    raw = body.target.strip()
    mode = (body.mode or "domain").lower()
    target = raw.lower().replace("https://", "").replace("http://", "").strip("/")

    if mode == "ip":
        import re
        if not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", target):
            raise HTTPException(400, "Invalid IP address")
    elif mode == "dork":
        if not target:
            raise HTTPException(400, "Target (or placeholder) required for dorking")
    elif mode == "shodan_search":
        if not raw:
            raise HTTPException(400, "Shodan query required")
        target = raw  # preserve case & spaces in query
    elif mode == "social_monitor":
        if not raw:
            raise HTTPException(400, "Brand name required")
        target = raw  # preserve brand as-entered (case/spacing matters for search)
    elif mode == "image_search":
        if not raw or len(raw) < 2:
            raise HTTPException(400, "Brand name required (min 2 chars)")
        target = raw  # preserve brand as-entered (case matters for image search)
    else:
        if not target or "." not in target:
            raise HTTPException(400, "Invalid target domain")

    scan_id = str(uuid.uuid4())
    doc = {
        "id": scan_id,
        "target": target,
        "mode": mode,
        "status": "queued",
        "phase": None,
        "progress": 0,
        "message": "Queued",
        "severity": None,
        "risk_score": None,
        "created_at": now_iso(),
        "completed_at": None,
        "error": None,
        "result": None,
        "dork_queries": body.dork_queries,
        "known_handles": body.known_handles,
        "extra_keywords": body.extra_keywords,
        "skip_screenshots": body.skip_screenshots,
        "skip_dorking": body.skip_dorking,
        "skip_directories": body.skip_directories,
        "skip_ports": body.skip_ports,
    }
    await db.scans.insert_one(doc)

    req = ScanRequest(
        target=target,
        mode=mode,
        dork_queries=body.dork_queries,
        known_handles=body.known_handles,
        extra_keywords=body.extra_keywords,
        skip_screenshots=body.skip_screenshots,
        skip_dorking=body.skip_dorking,
        skip_directories=body.skip_directories,
        skip_ports=body.skip_ports,
    )
    asyncio.create_task(_run_scan(scan_id, req))

    return ScanStatus(**{k: v for k, v in doc.items() if k in ScanStatus.model_fields})


@api.get("/scans", response_model=list[ScanStatus])
async def list_scans():
    cur = db.scans.find(
        {},
        {"_id": 0, "result": 0, "dork_queries": 0, "known_handles": 0, "extra_keywords": 0,
         "skip_screenshots": 0, "skip_dorking": 0, "skip_directories": 0, "skip_ports": 0},
    ).sort("created_at", -1).limit(200)
    return [ScanStatus(**doc) async for doc in cur]


@api.get("/scans/{scan_id}")
async def get_scan(scan_id: str):
    doc = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Scan not found")
    return doc


@api.get("/scans/{scan_id}/status", response_model=ScanStatus)
async def get_status(scan_id: str):
    doc = await db.scans.find_one(
        {"id": scan_id},
        {"_id": 0, "result": 0, "dork_queries": 0, "known_handles": 0, "extra_keywords": 0,
         "skip_screenshots": 0, "skip_dorking": 0, "skip_directories": 0, "skip_ports": 0},
    )
    if not doc:
        raise HTTPException(404, "Scan not found")
    return ScanStatus(**doc)


@api.get("/scans/{scan_id}/report", response_class=HTMLResponse)
async def get_report(scan_id: str):
    doc = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Scan not found")
    if doc.get("status") != "completed" or not doc.get("result"):
        raise HTTPException(400, "Scan not completed")

    from osint.models import ScanResult
    r = ScanResult(**doc["result"])
    return HTMLResponse(render_html(r))


@api.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str):
    res = await db.scans.delete_one({"id": scan_id})
    if res.deleted_count == 0:
        raise HTTPException(404, "Scan not found")
    await db.scan_labels.delete_many({"scan_id": scan_id})
    return {"ok": True}


# ── Labels (TP/FP triage for dorking & social hits) ─────
class LabelIn(BaseModel):
    url: str
    label: str | None = None  # "TP" | "FP" | None (clears)
    section: str  # "dorking" | "social"


@api.get("/scans/{scan_id}/labels")
async def get_labels(scan_id: str):
    cur = db.scan_labels.find({"scan_id": scan_id}, {"_id": 0})
    out: dict[str, dict] = {}
    async for doc in cur:
        out[doc["url"]] = {"label": doc.get("label"), "section": doc.get("section")}
    return out


@api.put("/scans/{scan_id}/labels")
async def set_label(scan_id: str, body: LabelIn):
    if body.label not in (None, "TP", "FP"):
        raise HTTPException(400, "label must be TP, FP, or null")
    if body.section not in ("dorking", "social"):
        raise HTTPException(400, "section must be 'dorking' or 'social'")
    key = {"scan_id": scan_id, "url": body.url}
    if body.label is None:
        await db.scan_labels.delete_one(key)
    else:
        await db.scan_labels.update_one(
            key,
            {"$set": {
                **key,
                "label": body.label,
                "section": body.section,
                "updated_at": now_iso(),
            }},
            upsert=True,
        )
    return {"ok": True}


@api.get("/settings")
async def get_settings():
    doc = await db.settings.find_one({"_id": "api_keys"}, {"_id": 0})
    if not doc:
        doc = {}
    # return masked (just indicate present/absent)
    out = {}
    for k in ("ipinfo_token", "abuseipdb_key", "virustotal_key", "otx_key", "shodan_key", "discord_webhook", "google_cse_id", "google_api_key", "serpapi_key"):
        v = doc.get(k) or ""
        out[k] = ("•" * 8 + v[-4:]) if v and len(v) > 4 else ""
        out[f"{k}_set"] = bool(v)
    return out


@api.put("/settings")
async def update_settings(body: SettingsIn):
    updates = {k: v for k, v in body.model_dump(exclude_none=True).items() if v}
    if not updates:
        return {"ok": True, "updated": 0}
    await db.settings.update_one(
        {"_id": "api_keys"}, {"$set": updates}, upsert=True
    )
    await _load_settings_overrides()
    return {"ok": True, "updated": len(updates)}


@api.post("/scans/{scan_id}/summary")
async def generate_scan_summary(scan_id: str):
    doc = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Scan not found")
    if doc.get("status") != "completed":
        raise HTTPException(400, "Scan not completed")
    # Reuse cached summary if present
    if doc.get("ai_summary") and doc.get("ai_summary", {}).get("text"):
        return doc["ai_summary"]
    summary = await generate_summary(doc)
    await db.scans.update_one({"id": scan_id}, {"$set": {"ai_summary": summary}})
    return summary


@api.get("/scans/{scan_id}/report.pdf")
async def get_report_pdf(scan_id: str, style: str = "exec"):
    doc = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(404, "Scan not found")
    if doc.get("status") != "completed" or not doc.get("result"):
        raise HTTPException(400, "Scan not completed")
    if style == "full":
        # Re-use the polished HTML report and convert to PDF
        from osint.models import ScanResult
        from weasyprint import HTML
        r = ScanResult(**doc["result"])
        pdf_bytes = HTML(string=render_html(r)).write_pdf()
        filename = f"osint-{scan_id}-full.pdf"
    else:
        ai_summary = (doc.get("ai_summary") or {}).get("text")
        pdf_bytes = render_exec_pdf(doc, ai_summary=ai_summary)
        filename = f"osint-{scan_id}-exec.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"inline; filename={filename}"},
    )


class TakedownIn(BaseModel):
    brand: str
    platform_id: str
    url: str
    handle: str | None = None
    reasons: list[str] = Field(default_factory=list)
    reporter_name: str = "[YOUR NAME]"
    reporter_company: str = "[YOUR COMPANY]"
    reporter_email: str = "[YOUR EMAIL]"


@api.post("/takedown/draft")
async def takedown_draft(body: TakedownIn):
    return build_takedown(
        brand=body.brand,
        platform_id=body.platform_id,
        url=body.url,
        handle=body.handle,
        reasons=body.reasons,
        reporter_name=body.reporter_name,
        reporter_company=body.reporter_company,
        reporter_email=body.reporter_email,
    )


app.include_router(api)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get("CORS_ORIGINS", "*").split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def _startup():
    # Seed SerpAPI key on first boot if not already configured
    existing = await db.settings.find_one({"_id": "api_keys"}) or {}
    if not existing.get("serpapi_key"):
        await db.settings.update_one(
            {"_id": "api_keys"},
            {"$set": {"serpapi_key": "87f7591bda346e164cfca9cdd7c2db438915d41ca6c9ab4f0f98aa88318dc917"}},
            upsert=True,
        )
    await _load_settings_overrides()
    logger.info("OSINT Pipeline API ready")


@app.on_event("shutdown")
async def _shutdown():
    client.close()
