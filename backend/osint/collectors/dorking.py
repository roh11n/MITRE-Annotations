"""Search-engine dorking with multi-provider fallback.

Primary: DuckDuckGo HTML   (no API key, honors dork operators site:/inurl:/intitle:/filetype:/ext:)
Secondary: Bing HTML
Tertiary: Mojeek HTML       (independent index)

Providers are tried in order per-query. The first one that returns results wins.
"""
import asyncio
import random
import re
from urllib.parse import urlparse, parse_qs, unquote

import httpx
from bs4 import BeautifulSoup

from osint.config import settings
from osint.models import DorkEntry, DorkResult


_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
]


class _BaseProvider:
    name: str = "base"

    def _headers(self) -> dict:
        return {
            "User-Agent": random.choice(_UA_POOL),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Upgrade-Insecure-Requests": "1",
        }

    async def search(self, query: str, num: int) -> list[DorkEntry]:  # pragma: no cover
        raise NotImplementedError


class SerpAPIProvider(_BaseProvider):
    """SerpAPI — real Google search results via SerpAPI gateway.
    Honors full Google dork syntax (site:/inurl:/intitle:/filetype:/ext:/"...").
    https://serpapi.com/search-api

    Returns:
        list[DorkEntry] — results (possibly empty = valid "no hits" response)
        None            — on actual provider failure (network/4xx/5xx)
    """
    name = "serpapi"
    URL = "https://serpapi.com/search.json"

    async def search(self, query: str, num: int) -> list[DorkEntry] | None:
        api_key = settings.serpapi_key
        if not api_key:
            return None
        params = {
            "engine": "google",
            "q": query,
            "api_key": api_key,
            "num": min(max(num, 1), 20),
            "hl": "en",
            "gl": "us",
        }
        try:
            async with httpx.AsyncClient(timeout=15) as c:
                r = await c.get(self.URL, params=params)
                if r.status_code != 200:
                    return None
                data = r.json()
        except Exception:
            return None
        out: list[DorkEntry] = []
        for item in (data.get("organic_results") or [])[:num]:
            href = item.get("link") or ""
            if not href.startswith("http"):
                continue
            out.append(DorkEntry(
                title=(item.get("title") or "")[:300],
                url=href,
                snippet=(item.get("snippet") or "")[:500],
            ))
        return out


class GoogleCSEProvider(_BaseProvider):
    """Google Custom Search JSON API — reliable primary provider when a CSE
    ID + API key are configured. Free tier: 100 queries/day.
    https://developers.google.com/custom-search/v1/overview
    """
    name = "google_cse"
    URL = "https://www.googleapis.com/customsearch/v1"

    async def search(self, query: str, num: int) -> list[DorkEntry] | None:
        cse_id = settings.google_cse_id
        api_key = settings.google_api_key
        if not (cse_id and api_key):
            return None
        params = {
            "key": api_key,
            "cx": cse_id,
            "q": query,
            "num": min(max(num, 1), 10),  # Google CSE max is 10
        }
        try:
            async with httpx.AsyncClient(timeout=10) as c:
                r = await c.get(self.URL, params=params)
                if r.status_code != 200:
                    return None
                data = r.json()
        except Exception:
            return None
        out: list[DorkEntry] = []
        for item in (data.get("items") or [])[:num]:
            href = item.get("link") or ""
            if not href.startswith("http"):
                continue
            out.append(DorkEntry(
                title=(item.get("title") or "")[:300],
                url=href,
                snippet=(item.get("snippet") or "")[:500],
            ))
        return out


class DuckDuckGoProvider(_BaseProvider):
    name = "duckduckgo"
    URL = "https://html.duckduckgo.com/html/"

    async def search(self, query: str, num: int) -> list[DorkEntry]:
        try:
            async with httpx.AsyncClient(
                timeout=8, headers=self._headers(), follow_redirects=True
            ) as c:
                # POST works more reliably than GET on the HTML endpoint
                r = await c.post(self.URL, data={"q": query, "kl": "us-en"})
                if r.status_code != 200 or not r.text:
                    return []
                return self._parse(r.text, num)
        except Exception:
            return []

    @staticmethod
    def _parse(html: str, num: int) -> list[DorkEntry]:
        soup = BeautifulSoup(html, "html.parser")
        out: list[DorkEntry] = []
        for res in soup.select("div.result, div.web-result"):
            a = res.select_one("a.result__a, a.result__url, h2 a")
            if not a:
                continue
            href = a.get("href") or ""
            # DDG sometimes wraps URLs via /l/?uddg=<encoded>
            if href.startswith("/l/") or "uddg=" in href:
                qs = parse_qs(urlparse(href).query)
                real = qs.get("uddg", [""])[0]
                if real:
                    href = unquote(real)
            if href.startswith("//"):
                href = "https:" + href
            if not href.startswith("http"):
                continue
            title = a.get_text(" ", strip=True)
            snip_el = res.select_one("a.result__snippet, div.result__snippet, .result__snippet")
            snippet = snip_el.get_text(" ", strip=True) if snip_el else ""
            out.append(DorkEntry(title=title[:300], url=href, snippet=snippet[:500]))
            if len(out) >= num:
                break
        return out


class BingProvider(_BaseProvider):
    name = "bing"
    URL = "https://www.bing.com/search"

    async def search(self, query: str, num: int) -> list[DorkEntry]:
        params = {"q": query, "count": max(num, 10), "setlang": "en-US"}
        try:
            async with httpx.AsyncClient(
                timeout=8, headers=self._headers(), follow_redirects=True
            ) as c:
                r = await c.get(self.URL, params=params)
                if r.status_code != 200 or not r.text:
                    return []
                return self._parse(r.text, num)
        except Exception:
            return []

    @staticmethod
    def _parse(html: str, num: int) -> list[DorkEntry]:
        soup = BeautifulSoup(html, "html.parser")
        out: list[DorkEntry] = []
        for li in soup.select("li.b_algo"):
            h2 = li.find("h2")
            a = h2.find("a") if h2 else None
            if not a:
                continue
            href = a.get("href") or ""
            if not href.startswith("http"):
                continue
            title = a.get_text(" ", strip=True)
            # Bing redirects through bing.com/ck — resolve if obvious
            if "bing.com/ck" in href:
                qs = parse_qs(urlparse(href).query)
                u = qs.get("u", [""])[0]
                if u.startswith("a1"):
                    try:
                        import base64
                        decoded = base64.b64decode(u[2:] + "==").decode(errors="ignore")
                        if decoded.startswith("http"):
                            href = decoded
                    except Exception:
                        pass
            snip_el = li.select_one("div.b_caption p, p.b_lineclamp4, p.b_lineclamp3, p.b_lineclamp2, p")
            snippet = snip_el.get_text(" ", strip=True) if snip_el else ""
            out.append(DorkEntry(title=title[:300], url=href, snippet=snippet[:500]))
            if len(out) >= num:
                break
        return out


class MojeekProvider(_BaseProvider):
    name = "mojeek"
    URL = "https://www.mojeek.com/search"

    async def search(self, query: str, num: int) -> list[DorkEntry]:
        params = {"q": query, "fmt": "html"}
        try:
            async with httpx.AsyncClient(
                timeout=8, headers=self._headers(), follow_redirects=True
            ) as c:
                r = await c.get(self.URL, params=params)
                if r.status_code != 200 or not r.text:
                    return []
                return self._parse(r.text, num)
        except Exception:
            return []

    @staticmethod
    def _parse(html: str, num: int) -> list[DorkEntry]:
        soup = BeautifulSoup(html, "html.parser")
        out: list[DorkEntry] = []
        for li in soup.select("a.ob, li.result, div.result, ul.results-standard li"):
            a = li if li.name == "a" else li.find("a", href=True)
            if not a:
                continue
            href = a.get("href") or ""
            if not href.startswith("http"):
                continue
            title = a.get_text(" ", strip=True)
            parent = li if li.name != "a" else li.parent
            snip_el = parent.select_one("p.s, p.result-snippet, p") if parent else None
            snippet = snip_el.get_text(" ", strip=True) if snip_el else ""
            # De-dup by href
            if any(e.url == href for e in out):
                continue
            out.append(DorkEntry(title=title[:300], url=href, snippet=snippet[:500]))
            if len(out) >= num:
                break
        return out


class GoogleDorker:
    """Kept name for backward compat — actually queries DDG→Bing→Mojeek."""

    def __init__(self, delay_range: tuple[float, float] = (1.2, 2.8)):
        self.delay_range = delay_range
        self.providers: list[_BaseProvider] = [
            SerpAPIProvider(),         # primary if serpapi_key is set (real Google results)
            GoogleCSEProvider(),       # secondary if google_cse_id + google_api_key are set
            DuckDuckGoProvider(),
            BingProvider(),
            MojeekProvider(),
        ]
        # Session-scoped provider health (consecutive-empty counter).
        # A provider with >=2 consecutive empty/timeout responses within this
        # instance is considered blocked and skipped for subsequent queries
        # to avoid wasting time on guaranteed failures.
        self._miss: dict[str, int] = {p.name: 0 for p in self.providers}
        self._success: dict[str, int] = {p.name: 0 for p in self.providers}
        self._fail_threshold = 2

    def provider_health(self) -> dict[str, str]:
        """Return per-provider status: 'ok' | 'blocked' | 'unused'."""
        out = {}
        for name in (p.name for p in self.providers):
            if self._success.get(name, 0) > 0:
                out[name] = "ok"
            elif self._miss.get(name, 0) >= self._fail_threshold:
                out[name] = "blocked"
            elif self._miss.get(name, 0) > 0:
                out[name] = "degraded"
            else:
                out[name] = "unused"
        return out

    async def run(
        self,
        target: str,
        custom_queries: list[str] | None = None,
        use_defaults: bool = True,
        max_results_per_query: int = 10,
    ) -> list[DorkResult]:
        queries: list[str] = []
        if use_defaults:
            for tmpl in settings.default_dork_templates:
                queries.append(tmpl.replace("{target}", target))
        if custom_queries:
            for q in custom_queries:
                queries.append(q.replace("{target}", target))

        # de-dup
        seen: set[str] = set()
        unique: list[str] = []
        for q in queries:
            q = q.strip()
            if q and q not in seen:
                seen.add(q)
                unique.append(q)

        results: list[DorkResult] = []
        for query in unique:
            entries = await self._try_providers(query, max_results_per_query)
            results.append(DorkResult(query=query, results=entries))
            await asyncio.sleep(random.uniform(*self.delay_range))
        return results

    async def _try_providers(self, query: str, num: int) -> list[DorkEntry]:
        for provider in self.providers:
            if self._miss.get(provider.name, 0) >= self._fail_threshold:
                continue  # provider blocked in this session, skip fast
            try:
                entries = await provider.search(query, num)
            except Exception:
                entries = None
            # None  = provider actually failed (network/captcha/etc) → count as miss
            # []    = provider succeeded but this specific query had 0 results → valid
            # [...] = provider succeeded with hits
            if entries is None:
                self._miss[provider.name] = self._miss.get(provider.name, 0) + 1
                await asyncio.sleep(random.uniform(0.3, 0.8))
                continue
            # Provider succeeded (possibly with empty result)
            self._miss[provider.name] = 0
            self._success[provider.name] = self._success.get(provider.name, 0) + 1
            if entries:
                for e in entries:
                    if e.snippet and not re.search(r"\[src:", e.snippet):
                        e.snippet = f"[src:{provider.name}] {e.snippet}"
                    elif not e.snippet:
                        e.snippet = f"[src:{provider.name}]"
            return entries
        return []
