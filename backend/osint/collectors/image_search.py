"""Brand-impersonation image search via SerpAPI Google Images engine.

Finds pages hosting logos / visual assets that may impersonate a brand —
useful for detecting phishing sites, fake merch stores, counterfeit social
profile pics, etc. Results include both the hosting page and the image URL.
"""
import httpx

from osint.config import settings
from osint.models import ImageHit, ImageSearchResult


class ImageSearcher:
    URL = "https://serpapi.com/search.json"

    async def run(
        self,
        brand: str,
        extra_keywords: list[str] | None = None,
        per_query: int = 20,
    ) -> ImageSearchResult:
        api_key = settings.serpapi_key
        if not api_key:
            return ImageSearchResult(
                brand=brand,
                queries=[],
                hits=[],
                total=0,
                error="SerpAPI key not configured. Add it in Settings.",
            )

        # Build a small set of targeted queries likely to surface impersonation
        # assets (logo reuse, fake stores, giveaway scams, counterfeit merch).
        base_queries = [
            f'"{brand}" logo',
            f'"{brand}" official',
            f'"{brand}" giveaway',
            f'"{brand}" free',
            f'"{brand}" login',
        ]
        for kw in (extra_keywords or [])[:3]:
            kw = kw.strip()
            if kw:
                base_queries.append(f'"{brand}" {kw}')

        # de-dup preserving order
        seen: set[str] = set()
        queries: list[str] = []
        for q in base_queries:
            if q not in seen:
                seen.add(q)
                queries.append(q)

        all_hits: list[ImageHit] = []
        async with httpx.AsyncClient(timeout=15) as c:
            for q in queries:
                params = {
                    "engine": "google_images",
                    "q": q,
                    "api_key": api_key,
                    "ijn": "0",
                    "hl": "en",
                    "gl": "us",
                }
                try:
                    r = await c.get(self.URL, params=params)
                    if r.status_code != 200:
                        continue
                    data = r.json()
                except Exception:
                    continue

                items = data.get("images_results") or []
                for it in items[:per_query]:
                    thumb = it.get("thumbnail") or ""
                    source_url = it.get("link") or ""
                    original = it.get("original") or ""
                    if not thumb or not source_url:
                        continue
                    all_hits.append(ImageHit(
                        query=q,
                        title=(it.get("title") or "")[:200],
                        thumbnail=thumb,
                        source_url=source_url,
                        original=original or None,
                        source_name=(it.get("source") or "")[:100] or None,
                    ))

        # de-dup by source_url+thumbnail to avoid near-duplicates
        dedup: list[ImageHit] = []
        seen_keys: set[str] = set()
        for h in all_hits:
            k = f"{h.source_url}::{h.thumbnail}"
            if k in seen_keys:
                continue
            seen_keys.add(k)
            dedup.append(h)

        return ImageSearchResult(
            brand=brand,
            queries=queries,
            hits=dedup,
            total=len(dedup),
        )
