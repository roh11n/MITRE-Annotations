# OSINT Pipeline - PRD

## Original Problem Statement
Deploy the app from the GitHub link (https://github.com/roh11n/OSINT-Test) as-is, without modifications.

## What Was Done (2026-04-22)
- Received code as ZIP upload (GitHub repo inaccessible - likely private/404)
- Extracted to /app preserving protected .env files (MONGO_URL, DB_NAME, REACT_APP_BACKEND_URL)
- Installed backend deps (pip install -r requirements.txt)
- Installed frontend deps (yarn install)
- Restarted supervisor services - backend + frontend RUNNING
- Verified: GET /api/ returns {"message":"OSINT Pipeline API","status":"ok"}
- Verified: Frontend homepage renders with cyberpunk terminal theme (SCAN/HISTORY/SETTINGS)

## App Overview
OSINT Pipeline — recon tool supporting Domain / Website / IP / Dork / Shodan / Social modes.
FastAPI backend + React frontend + MongoDB. Background async scans with progress tracking.

## Required API Keys (configured via /api/settings PUT)
- ipinfo_token, abuseipdb_key, virustotal_key, otx_key, shodan_key
- discord_webhook, google_cse_id, google_api_key

## Status
- Deployed as-is from source zip. No code changes.
- Ready for user to click "Deploy" button for production.

## Next Action Items
- User to click Deploy button in Emergent UI for production deployment
- User to configure API keys via Settings page for full scan functionality
