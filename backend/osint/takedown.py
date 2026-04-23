"""DMCA / platform takedown email drafter.

Generates a pre-filled takedown / report email for a suspected impersonation
account or post on a social platform. Templates per platform; editable by user.
"""

PLATFORM_TO_EMAIL = {
    "instagram": "ip@fb.com",           # Meta IP Operations
    "facebook":  "ip@fb.com",
    "twitter_x": "copyright@twitter.com",
    "pinterest": "copyright@pinterest.com",
    "threads":   "ip@fb.com",
    "tiktok":    "copyright@tiktok.com",
    "reddit":    "contact@reddit.com",
    "linkedin":  "legalcomplaint@linkedin.com",
    "youtube":   "copyright@youtube.com",
}

PLATFORM_LABEL = {
    "instagram": "Instagram",
    "facebook":  "Facebook",
    "twitter_x": "Twitter / X",
    "pinterest": "Pinterest",
    "threads":   "Threads",
    "tiktok":    "TikTok",
    "reddit":    "Reddit",
    "linkedin":  "LinkedIn",
    "youtube":   "YouTube",
}


def build_takedown(
    brand: str,
    platform_id: str,
    url: str,
    handle: str | None = None,
    reasons: list[str] | None = None,
    reporter_name: str = "[YOUR NAME]",
    reporter_company: str = "[YOUR COMPANY]",
    reporter_email: str = "[YOUR EMAIL]",
) -> dict:
    """Returns {to, subject, body} suitable for a mailto: or copy-paste."""
    plat_label = PLATFORM_LABEL.get(platform_id, platform_id.title())
    to = PLATFORM_TO_EMAIL.get(platform_id, "trust-safety@example.com")
    handle_disp = ("@" + handle) if handle else "(profile at the URL below)"
    reasons_bullets = "\n".join(f"  - {r}" for r in (reasons or []) if r)
    if not reasons_bullets:
        reasons_bullets = "  - Account impersonates our brand and is not authorized by us.\n  - Use of our name, logo, or brand assets without permission."

    subject = f"Trademark / Impersonation Report — {plat_label} — {brand}"

    body = f"""To Trust & Safety / Legal,

I am writing on behalf of {reporter_company} to report an unauthorized
account that is impersonating our brand "{brand}" on {plat_label}.

Infringing account: {handle_disp}
Infringing URL: {url}

Grounds for this report:
{reasons_bullets}

{reporter_company} is the rightful owner of the "{brand}" name and
associated brand assets. The account listed above has not been
authorized by us to use our brand, logos, or any related trademarks.
We request that {plat_label} review this account and take appropriate
action (suspension / removal) under your impersonation and trademark
enforcement policies.

I declare, under penalty of perjury, that the information in this
notice is accurate and that I am authorized to act on behalf of
{reporter_company}.

Thank you for your prompt attention.

Sincerely,
{reporter_name}
{reporter_company}
{reporter_email}
"""
    return {"to": to, "subject": subject, "body": body, "platform_label": plat_label}
