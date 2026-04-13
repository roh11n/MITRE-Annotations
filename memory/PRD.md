# TH-Agent v3 - Product Requirements Document

## Original Problem Statement
Build a web app from a Python-based Unified Behavioral Threat Hunting Pipeline (TH-Agent v3) that ingests threat intelligence articles, performs NLP/TF-IDF analysis for MITRE ATT&CK TTP mapping, generates hunting hypotheses, validates them via LLM, and exports multi-platform detection queries.

## Architecture
- **Frontend**: React 19 + Tailwind CSS + Shadcn UI + react-syntax-highlighter
- **Backend**: FastAPI + Motor (async MongoDB) + scikit-learn + BeautifulSoup + pytesseract
- **Database**: MongoDB (users, analyses, login_attempts collections)
- **LLM**: OpenAI GPT-4o via Emergent LLM key + OpenRouter integration
- **Auth**: JWT (httpOnly cookies) with bcrypt password hashing
- **OCR**: Tesseract OCR + Pillow for image text extraction

## User Personas
1. **Threat Hunter**: Primary user who ingests articles and generates detection queries
2. **SOC Analyst**: Uses generated queries for platform-specific threat detection
3. **Security Manager**: Reviews hypothesis collections and validation results

## Core Requirements (Static)
- JWT authentication (register/login/logout)
- Article ingestion (URL fetch + manual text paste + image OCR)
- NLP analysis pipeline (TF-IDF TTP mapping, IOC extraction, entity recognition, behavioral extraction)
- Hunting hypothesis generation with confidence scoring
- LLM validation of hypotheses (single + bulk) via OpenAI + OpenRouter
- Multi-platform query generation (Sigma, KQL/MDE, CrowdStrike LogScale, SentinelOne)
- Excel/CSV export
- Dashboard overview with aggregate statistics
- Hypothesis collection view with search/filter
- Query collection view with platform sub-menus
- Analysis history with CRUD

## What's Been Implemented

### Session 1 (Jan 2026) - MVP
- Full JWT authentication with admin seeding and brute force protection
- Complete NLP engine (TF-IDF, behavioral anchors, IOC regex, entity patterns)
- 24 MITRE ATT&CK technique behavioral anchor queries across 4 platforms
- Analysis pipeline: ingest -> NLP extraction -> hypothesis generation -> query mapping
- LLM validation via OpenAI GPT-4o (Emergent key) + OpenRouter support
- Excel/CSV export with multi-sheet workbook
- Dark theme UI with Outfit/IBM Plex Sans/JetBrains Mono typography
- Sidebar navigation with platform sub-menus
- Hypothesis & Query collection views
- Analysis history
- Settings page for LLM provider config

### Session 2 (Jan 2026) - Feature Additions
- **Dashboard Overview**: Aggregate statistics page with stat cards (analyses, hypotheses, queries, LLM score), Top TTPs bar chart, Tactic Distribution, Confidence Breakdown, Platform Queries grid, IOC Summary, Entity tags, Recent Analyses list
- **Bulk LLM Validation**: "Validate All" button in hypotheses tab that validates all unvalidated hypotheses sequentially via OpenAI. Skips already-validated ones. Progress tracking in UI.
- **Image OCR Support**: New "Image OCR" tab in New Analysis with drag-and-drop image upload. Uses Tesseract OCR + Pillow backend. Extracted text appended to analysis textarea.

## Testing Status
- Backend: 95.5% (21/22 tests passed)
- Frontend: 100% (all features working)
- Only failing test: URL ingestion (external network restriction in container)

## Backlog
### P1 (High)
- Batch URL ingestion (multiple articles at once)
- Real-time analysis progress indicators
- Hypothesis tagging and grouping

### P2 (Medium)
- User roles and team workspaces
- Custom MITRE technique corpus expansion
- Query template customization per platform
- Analysis comparison/diff view
- STIX/TAXII feed integration

### Next Tasks
- Shareable Hunt Packages (unique link with analysis + queries for team sharing)
- Dashboard time-range filtering (last 7d/30d/all)
- Bulk export across multiple analyses
