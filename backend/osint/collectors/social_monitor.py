"""Social-brand impersonation monitor via dorking.

Queries DDG→Bing→Mojeek per platform (reuses the GoogleDorker multi-provider chain)
and applies lightweight heuristics to classify each hit as OFFICIAL / SUSPICIOUS /
UNCLASSIFIED based on known-handle match, scam keywords, and typo-squat distance
against the brand name.
"""
from __future__ import annotations

import asyncio
import re
from typing import Iterable
from urllib.parse import urlparse

from osint.collectors.dorking import GoogleDorker
from osint.models import (
    DorkEntry,
    SocialMonitorHit,
    SocialMonitorPlatformResult,
    SocialMonitorResult,
)

# Canonical platform definitions — host patterns + human label.
PLATFORMS: list[dict] = [
    {"id": "instagram", "label": "Instagram", "sites": ["instagram.com"]},
    {"id": "facebook",  "label": "Facebook",  "sites": ["facebook.com"]},
    {"id": "twitter_x", "label": "Twitter / X", "sites": ["twitter.com", "x.com"]},
    {"id": "pinterest", "label": "Pinterest", "sites": ["pinterest.com"]},
    {"id": "threads",   "label": "Threads",   "sites": ["threads.net"]},
    {"id": "tiktok",    "label": "TikTok",    "sites": ["tiktok.com"]},
    {"id": "reddit",    "label": "Reddit",    "sites": ["reddit.com"]},
    {"id": "linkedin",  "label": "LinkedIn",  "sites": ["linkedin.com"]},
    {"id": "youtube",   "label": "YouTube",   "sites": ["youtube.com"]},
]

# Words that commonly appear in impersonation / scam posts.
SCAM_KEYWORDS = {
    "giveaway", "airdrop", "crypto", "bitcoin", "btc", "eth",
    "nft", "wallet", "free", "claim", "reward", "refund",
    "support", "helpdesk", "customer care", "dm to buy",
    "investment", "double your", "official", "verified",
    "real", "authentic", "new account",
}


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(cur[-1] + 1, prev[j] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _extract_handle(url: str) -> str | None:
    """Best-effort handle/slug extraction from a platform URL path."""
    try:
        p = urlparse(url)
    except Exception:
        return None
    parts = [x for x in (p.path or "").split("/") if x]
    if not parts:
        return None
    # Platform-specific handle position
    host = (p.netloc or "").lower()
    # Non-profile path prefixes to skip (these are posts/content, not accounts)
    SKIP_SEGMENTS = {
        "reel", "reels", "p", "explore", "stories", "tv", "tag", "tags",
        "posts", "videos", "video", "photo", "watch", "shorts", "pin",
        "ideas", "topics", "search", "hashtag", "status", "i",
    }
    if "instagram.com" in host or "threads.net" in host:
        if parts[0].lower() in SKIP_SEGMENTS:
            return None  # it's a post, not an account
        h = parts[0].lstrip("@")
        return h or None
    if "twitter.com" in host or "x.com" in host:
        if parts[0].lower() in SKIP_SEGMENTS or parts[0].lower() in {"home", "i", "hashtag"}:
            return None
        return parts[0].lstrip("@") or None
    if "tiktok.com" in host:
        # @handle/video/123 → handle
        if parts[0].startswith("@"):
            return parts[0].lstrip("@")
        if parts[0].lower() in SKIP_SEGMENTS:
            return None
        return parts[0] or None
    if "facebook.com" in host:
        # /pages/Name/123  or /profile.php?id=…  or /BrandName/posts/…
        if parts[0] == "pages" and len(parts) > 1:
            return parts[1]
        if parts[0].lower() in {"watch", "events", "groups", "marketplace", "sharer", "dialog"}:
            return None
        return parts[0] or None
    if "linkedin.com" in host and parts[0] in {"in", "company", "school"} and len(parts) > 1:
        return parts[1]
    if "youtube.com" in host:
        if parts[0].startswith("@"):
            return parts[0].lstrip("@")
        if parts[0] in {"c", "channel", "user"} and len(parts) > 1:
            return parts[1]
        if parts[0].lower() in SKIP_SEGMENTS:
            return None
        return None
    if "reddit.com" in host:
        if parts[0] in {"user", "u"} and len(parts) > 1:
            return f"u/{parts[1]}"
        if parts[0] == "r" and len(parts) > 1:
            return f"r/{parts[1]}"
        return None
    if "pinterest.com" in host:
        if parts[0].lower() in SKIP_SEGMENTS:
            return None
        return parts[0] or None
    return parts[0]


def _normalise(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


class SocialMonitor:
    def __init__(self, dorker: GoogleDorker | None = None):
        self.dorker = dorker or GoogleDorker(delay_range=(0.6, 1.4))

    # ─────────────────────── public API ───────────────────────
    async def run(
        self,
        brand: str,
        known_handles: Iterable[str] | None = None,
        extra_keywords: Iterable[str] | None = None,
        max_results_per_query: int = 10,
        progress_cb=None,
    ) -> SocialMonitorResult:
        brand = (brand or "").strip()
        handles_norm = {_normalise(h.lstrip("@")) for h in (known_handles or []) if h}
        extras = [k.strip() for k in (extra_keywords or []) if k and k.strip()]

        # Run platform searches sequentially to avoid tripping search-engine
        # rate limits (DDG / Bing aggressively block parallel burst traffic).
        platform_results: list = []
        for idx, p in enumerate(PLATFORMS, start=1):
            if progress_cb:
                try:
                    pct = 15 + int(70 * idx / len(PLATFORMS))
                    await progress_cb("social_monitor", pct,
                                      f"[{idx}/{len(PLATFORMS)}] {p['label']}")
                except Exception:
                    pass
            try:
                pr = await self._run_platform(p, brand, extras, max_results_per_query)
            except Exception as e:
                pr = e
            platform_results.append(pr)

        results: list[SocialMonitorPlatformResult] = []
        total_susp = 0
        total_off = 0
        total = 0
        for p_meta, pr in zip(PLATFORMS, platform_results):
            if isinstance(pr, Exception) or pr is None:
                results.append(SocialMonitorPlatformResult(
                    platform_id=p_meta["id"], platform_label=p_meta["label"],
                    hits=[], total=0, suspicious_count=0, official_count=0,
                ))
                continue

            classified: list[SocialMonitorHit] = []
            for entry in pr:
                hit = self._classify(brand, entry, handles_norm, p_meta)
                classified.append(hit)

            classified.sort(key=lambda h: (-h.suspicion_score, h.classification != "SUSPICIOUS"))
            susp = sum(1 for h in classified if h.classification == "SUSPICIOUS")
            off = sum(1 for h in classified if h.classification == "OFFICIAL")

            results.append(SocialMonitorPlatformResult(
                platform_id=p_meta["id"],
                platform_label=p_meta["label"],
                hits=classified,
                total=len(classified),
                suspicious_count=susp,
                official_count=off,
            ))
            total += len(classified)
            total_susp += susp
            total_off += off

        return SocialMonitorResult(
            brand=brand,
            known_handles=list({h.lstrip("@") for h in (known_handles or []) if h}),
            extra_keywords=extras,
            platforms=results,
            total_hits=total,
            total_suspicious=total_susp,
            total_official=total_off,
        )

    # ─────────────────────── internals ───────────────────────
    async def _run_platform(
        self,
        p_meta: dict,
        brand: str,
        extras: list[str],
        per_query: int,
    ) -> list[DorkEntry]:
        queries = self._build_queries(p_meta, brand, extras)

        seen_urls: set[str] = set()
        collected: list[DorkEntry] = []
        for q in queries:
            entries = await self.dorker._try_providers(q, per_query)  # reuse provider chain
            for e in entries:
                if e.url in seen_urls:
                    continue
                seen_urls.add(e.url)
                collected.append(e)
        return collected

    @staticmethod
    def _build_queries(p_meta: dict, brand: str, extras: list[str]) -> list[str]:
        sites = p_meta["sites"]
        if len(sites) == 1:
            site_expr = f'site:{sites[0]}'
        else:
            site_expr = "(" + " OR ".join(f"site:{s}" for s in sites) + ")"

        # Keep query count low per-platform to stay under engine rate limits.
        q = [
            f'{site_expr} "{brand}"',
            f'{site_expr} "#{brand}"',                                       # hashtag posts
            f'{site_expr} {brand} (official OR verified OR giveaway OR support OR airdrop)',
        ]
        for kw in extras[:2]:
            q.append(f'{site_expr} {brand} "{kw}"')
        return q

    @staticmethod
    def _classify(
        brand: str,
        entry: DorkEntry,
        known_handles_norm: set[str],
        p_meta: dict,
    ) -> SocialMonitorHit:
        handle = _extract_handle(entry.url)
        handle_norm = _normalise((handle or "").lstrip("@"))
        brand_norm = _normalise(brand)

        hay = f"{entry.title} {entry.snippet} {handle or ''}".lower()

        score = 0
        reasons: list[str] = []

        # 1. Known official handle?
        if handle_norm and handle_norm in known_handles_norm:
            return SocialMonitorHit(
                platform_id=p_meta["id"],
                title=entry.title,
                url=entry.url,
                snippet=entry.snippet,
                handle=handle,
                classification="OFFICIAL",
                suspicion_score=0,
                reasons=["Matches provided known-handle"],
            )

        # 2. Scam keyword density
        kw_hits = [k for k in SCAM_KEYWORDS if k in hay]
        if kw_hits:
            score += min(40, 8 * len(kw_hits))
            reasons.append(f"scam-keywords: {', '.join(kw_hits[:4])}")

        # 3. Typo-squat / lookalike handle
        if handle_norm and brand_norm and handle_norm != brand_norm:
            dist = _levenshtein(brand_norm, handle_norm)
            if 0 < dist <= 2 and abs(len(brand_norm) - len(handle_norm)) <= 2:
                score += 35
                reasons.append(f"lookalike-handle (edit-distance={dist})")
            elif brand_norm in handle_norm and handle_norm != brand_norm:
                # contains brand but with extras ("acme_support", "officialacme123")
                score += 20
                reasons.append("brand-with-affix handle")

        # 4. "official" / "real" in handle/title but not an official handle
        if handle_norm and any(w in handle_norm for w in ("official", "real", "verified", "support")):
            score += 20
            reasons.append("handle claims authenticity")

        # 5. Brand not in handle at all → unclassified (fan page / mention)
        if not handle_norm or brand_norm not in handle_norm:
            score = max(0, score - 10)

        score = max(0, min(100, score))
        classification = (
            "SUSPICIOUS" if score >= 30 else
            "UNCLASSIFIED"
        )
        return SocialMonitorHit(
            platform_id=p_meta["id"],
            title=entry.title,
            url=entry.url,
            snippet=entry.snippet,
            handle=handle,
            classification=classification,
            suspicion_score=score,
            reasons=reasons,
        )
