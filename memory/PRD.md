# TH-Agent v3 - Product Requirements Document

## Original Problem Statement
Build a web app from a Python-based Unified Behavioral Threat Hunting Pipeline (TH-Agent v3) that ingests threat intelligence articles, performs NLP/TF-IDF analysis for MITRE ATT&CK TTP mapping, generates hunting hypotheses, validates them via LLM, and exports multi-platform detection queries.

## Architecture
- **Frontend**: React 19 + Tailwind CSS + Shadcn UI + react-syntax-highlighter
- **Backend**: FastAPI + Motor (async MongoDB) + scikit-learn + BeautifulSoup
- **Database**: MongoDB (users, analyses, login_attempts collections)
- **LLM**: OpenAI GPT-4o via Emergent LLM key + OpenRouter integration
- **Auth**: JWT (httpOnly cookies) with bcrypt password hashing

## User Personas
1. **Threat Hunter**: Primary user who ingests articles and generates detection queries
2. **SOC Analyst**: Uses generated queries for platform-specific threat detection
3. **Security Manager**: Reviews hypothesis collections and validation results

## Core Requirements
- JWT authentication (register/login/logout)
- Article ingestion (URL fetch + manual text paste)
- NLP analysis pipeline (TF-IDF TTP mapping, IOC extraction, entity recognition, behavioral extraction)
- Hunting hypothesis generation with confidence scoring
- LLM validation of hypotheses (OpenAI + OpenRouter)
- Multi-platform query generation (Sigma, KQL/MDE, CrowdStrike LogScale, SentinelOne)
- Excel/CSV export
- Hypothesis collection view with search/filter
- Query collection view with platform sub-menus
- Analysis history with CRUD

## What's Been Implemented (Jan 2026)
- Full JWT authentication with admin seeding and brute force protection
- Complete NLP engine (TF-IDF, behavioral anchors, IOC regex, entity patterns)
- 24 MITRE ATT&CK technique behavioral anchor queries across 4 platforms
- Analysis pipeline: ingest -> NLP extraction -> hypothesis generation -> query mapping
- LLM validation via OpenAI GPT-4o (Emergent key) + OpenRouter support
- Excel/CSV export with multi-sheet workbook
- Dark theme UI with Outfit/IBM Plex Sans/JetBrains Mono typography
- Sidebar navigation with platform sub-menus
- Split-screen auth page with cyber security background

## Testing Status
- Backend: 94.7% (18/19 tests passed)
- Frontend: 95% (all core features working)
- Overall: 95%

## Backlog
### P0 (Critical)
- None remaining

### P1 (High)
- Image OCR support for threat reports (pytesseract integration)
- Batch URL ingestion (multiple articles at once)
- Bulk LLM validation (validate all hypotheses at once)

### P2 (Medium)
- User roles and team workspaces
- Custom MITRE technique corpus expansion
- Query template customization per platform
- Analysis comparison/diff view

### Next Tasks
- Add real-time analysis progress indicators
- Implement hypothesis tagging and grouping
- Add STIX/TAXII feed integration
- Dashboard overview with aggregate stats
