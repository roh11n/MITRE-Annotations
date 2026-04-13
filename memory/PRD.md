# TH-Agent v3 - Product Requirements Document

## Architecture
- **Frontend**: React 19 + Tailwind CSS + Shadcn UI + react-syntax-highlighter
- **Backend**: FastAPI + Motor (async MongoDB) + scikit-learn + BeautifulSoup + pytesseract
- **LLM**: Claude 4 Sonnet (primary) + GPT-4o (fallback) via Emergent LLM key + OpenRouter
- **Auth**: JWT (httpOnly cookies) + bcrypt
- **OCR**: Tesseract + Pillow

## Analysis Pipeline
```
Article (URL/Text/OCR) → NLP Engine (TTP extraction, IOCs, entities, behaviors)
                       → LLM Generation (Claude 4 Sonnet / GPT-4o fallback)
                         → Contextual hypotheses with titles, tags, technique mappings
                         → Platform queries (Sigma, KQL, CrowdStrike, SentinelOne)
                       → Behavioral anchor augmentation for uncovered TTPs
```

## Implemented Features
- JWT auth, admin seeding, brute force protection
- Article ingestion: URL fetch (SSL fallback, paragraph extraction fallback), manual text, image OCR
- NLP: TF-IDF TTP mapping, IOC regex, entity recognition, behavior extraction
- LLM hypothesis + query generation (Claude primary, GPT-4o fallback, template last resort)
- Hypothesis tagging (auto LLM + manual), grouping (by tactic/tag/confidence)
- Multi-platform queries: Sigma YAML, KQL/MDE, CrowdStrike LogScale, SentinelOne Power Query
- Bulk LLM validation, single validation
- Dashboard overview with aggregate stats
- Export: Excel + CSV
- Analysis history, hypothesis collection, query collection with platform sub-menus

## Testing: 100% backend / 90% frontend

## Backlog
- P1: Batch URL ingestion, time-range dashboard filtering, shareable hunt packages
- P2: Team workspaces, STIX/TAXII feeds, threat hunt playbook PDF export
