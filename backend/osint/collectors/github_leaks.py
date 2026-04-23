"""GitHub leak dorker — curated Google-dork queries run via SerpAPI.

Uses the shared GoogleDorker provider chain (SerpAPI primary) to find:
  - Source-code leaks mentioning the brand/domain
  - Secrets checked into repos (AKIA, password=, api_key=)
  - Config files (.env, docker-compose.yml) referencing the brand
  - Gists referencing the brand
"""
from osint.collectors.dorking import GoogleDorker
from osint.models import DorkEntry


GITHUB_DORK_TEMPLATES = [
    'site:github.com "{target}"',
    'site:github.com "{target}" password',
    'site:github.com "{target}" api_key OR apikey OR secret',
    'site:github.com "{target}" AKIA',
    'site:github.com "{target}" filename:.env',
    'site:github.com "{target}" filename:credentials',
    'site:gist.github.com "{target}"',
]


class GitHubLeakDorker:
    def __init__(self, dorker: GoogleDorker | None = None):
        self.dorker = dorker or GoogleDorker(delay_range=(0.5, 1.2))

    async def run(self, target: str, per_query: int = 8) -> list[dict]:
        """Returns list of {query, results:list[DorkEntry]}."""
        out: list[dict] = []
        seen_urls: set[str] = set()
        for tmpl in GITHUB_DORK_TEMPLATES:
            q = tmpl.replace("{target}", target)
            entries = await self.dorker._try_providers(q, per_query)
            deduped: list[DorkEntry] = []
            for e in entries or []:
                if e.url in seen_urls:
                    continue
                seen_urls.add(e.url)
                deduped.append(e)
            out.append({"query": q, "results": [e.model_dump() for e in deduped]})
        return out
