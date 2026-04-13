# TH-Agent v3 - PRD

## Architecture
- Frontend: React 19 + Tailwind + react-syntax-highlighter
- Backend: FastAPI + Motor + scikit-learn + BeautifulSoup + httpx (async) + pytesseract
- LLM: Claude 4 Sonnet (primary) + GPT-4o (fallback) via Emergent LLM key
- Auth: JWT httpOnly cookies + bcrypt

## Analysis Pipeline
Article (URL/Text/OCR) → NLP (TTP extraction, IOCs, entities, behaviors)
                       → LLM (Claude/GPT-4o) → Contextual hypotheses + platform queries
                       → Behavioral anchor augmentation for uncovered TTPs

## URL Fetch: async httpx with 3 retries, SSL fallback, og:title extraction, paragraph-based content fallback
## Testing: 100% backend / 95% frontend
## Backlog: P1: batch URL ingestion, time-range dashboard filtering
