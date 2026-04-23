"""Archive.org Wayback Machine timeline collector.

Uses the `/wayback/available` API which is faster and more reliable than the
CDX API. Probes years 1996..current in parallel, each probe returns the
closest snapshot. Provides a rough snapshot timeline.

https://archive.org/help/wayback_api.php
"""
import asyncio
import datetime
import httpx

AVAIL_URL = "https://archive.org/wayback/available"


class WaybackCollector:
    async def _probe(self, c: httpx.AsyncClient, target: str, year: int) -> dict | None:
        try:
            r = await c.get(AVAIL_URL, params={"url": target, "timestamp": str(year)})
            if r.status_code != 200:
                return None
            data = r.json()
            snap = (data.get("archived_snapshots") or {}).get("closest") or {}
            if not snap.get("available"):
                return None
            return {"year": year, "timestamp": snap.get("timestamp", ""), "url": snap.get("url", "")}
        except Exception:
            return None

    async def collect(self, target: str) -> dict | None:
        # Strip protocol
        t = target.replace("https://", "").replace("http://", "").strip("/")
        current_year = datetime.datetime.now().year
        years = list(range(1996, current_year + 1))

        async with httpx.AsyncClient(timeout=6) as c:
            probes = await asyncio.gather(*[self._probe(c, t, y) for y in years])

        hits = [p for p in probes if p]
        if not hits:
            return {
                "target": t,
                "total_snapshots": 0,
                "first_snapshot": None,
                "last_snapshot": None,
                "snapshots_by_year": {},
                "recent_snapshots": [],
            }

        # De-dup by timestamp (consecutive probes may return same snapshot)
        seen_ts: set[str] = set()
        unique: list[dict] = []
        for h in sorted(hits, key=lambda x: x["timestamp"]):
            if h["timestamp"] in seen_ts:
                continue
            seen_ts.add(h["timestamp"])
            unique.append(h)

        def _fmt_date(ts: str) -> str:
            try:
                return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
            except Exception:
                return ts

        def _fmt_disp(ts: str) -> str:
            try:
                return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}"
            except Exception:
                return ts

        years_count: dict[str, int] = {}
        snapshots: list[dict] = []
        for h in unique:
            y = h["timestamp"][:4]
            years_count[y] = years_count.get(y, 0) + 1
            snapshots.append({
                "timestamp": h["timestamp"],
                "display": _fmt_disp(h["timestamp"]),
                "url": h["url"].replace("http://web.archive.org/web/", "").split("/", 1)[-1] if "/web/" in h["url"] else h["url"],
                "archive_url": h["url"],
            })

        snapshots.sort(key=lambda x: x["timestamp"], reverse=True)

        return {
            "target": t,
            "total_snapshots": len(unique),
            "first_snapshot": _fmt_date(unique[0]["timestamp"]),
            "last_snapshot": _fmt_date(unique[-1]["timestamp"]),
            "snapshots_by_year": dict(sorted(years_count.items())),
            "recent_snapshots": snapshots[:40],
        }
