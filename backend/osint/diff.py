"""Diff two scans of the same target to find newly-appeared URLs."""


def _extract_urls(result: dict) -> dict[str, set[str]]:
    """Flatten URLs from social / dorking / images sections."""
    out = {"social": set(), "dorking": set(), "images": set()}
    sm = (result or {}).get("social_monitor") or {}
    for p in sm.get("platforms") or []:
        for h in p.get("hits") or []:
            u = h.get("url")
            if u:
                out["social"].add(u)
    for d in (result or {}).get("dorking") or []:
        for e in d.get("results") or []:
            u = e.get("url")
            if u:
                out["dorking"].add(u)
    img = (result or {}).get("image_search") or {}
    for h in img.get("hits") or []:
        u = h.get("source_url")
        if u:
            out["images"].add(u)
    return out


def compute_diff(current: dict, previous: dict | None) -> dict:
    """Return ScanDiff-compatible dict with URLs new in `current` vs `previous`."""
    if not previous:
        return {
            "previous_scan_id": None,
            "previous_scan_at": None,
            "new_social_urls": [],
            "new_dorking_urls": [],
            "new_image_urls": [],
        }
    cur = _extract_urls(current.get("result") or {})
    prev = _extract_urls(previous.get("result") or {})
    return {
        "previous_scan_id": previous.get("id"),
        "previous_scan_at": previous.get("completed_at") or previous.get("created_at"),
        "new_social_urls": sorted(cur["social"] - prev["social"]),
        "new_dorking_urls": sorted(cur["dorking"] - prev["dorking"]),
        "new_image_urls": sorted(cur["images"] - prev["images"]),
    }
