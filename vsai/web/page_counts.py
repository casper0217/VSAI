"""Aggregate page metadata for existing browser snapshots. No extra navigation."""
from __future__ import annotations

from vsai.web.observation_model import BrowserCookieCounts, BrowserPageCounts

SCHEMA = "page-counts-v1"

# Executed unchanged by Python Playwright and the VM's Node driver.
DOCUMENT_SCRIPT = """(() => {
    const result = {
        forms: document.querySelectorAll('form').length,
        hidden_inputs: document.querySelectorAll('input[type="hidden" i]').length,
        scripts: 0, inline: 0, same_origin: 0, other_origin: 0, unclassified: 0
    };
    for (const tag of document.querySelectorAll('script')) {
        result.scripts++;
        const src = tag.getAttribute('src');
        if (src === null) { result.inline++; continue; }
        let source;
        try { if (src.trim()) source = new URL(src, document.baseURI); }
        catch { /* Invalid or opaque sources stay unclassified. */ }
        if (!source || !['http:', 'https:'].includes(source.protocol) || location.origin === 'null')
            result.unclassified++;
        else if (source.origin === location.origin) result.same_origin++;
        else result.other_origin++;
    }
    return result;
})()"""


def cookie_counts(rows: list) -> BrowserCookieCounts | None:
    if any(type(row.get(key)) is not bool for row in rows for key in ("httpOnly", "secure")):
        return None
    modes = [row.get("sameSite") for row in rows]
    return BrowserCookieCounts(
        total=len(rows), http_only=sum(r["httpOnly"] for r in rows), secure=sum(r["secure"] for r in rows),
        strict=modes.count("Strict"), lax=modes.count("Lax"), none=modes.count("None"),
        unknown=sum(m not in ("Strict", "Lax", "None") for m in modes))


def measure_page(page) -> BrowserPageCounts:
    from playwright.sync_api import Error

    url = page.url
    try:
        document = page.evaluate(DOCUMENT_SCRIPT)
    except Error:
        document = None
    try:
        cookies = cookie_counts(page.context.cookies([url])) if url.startswith(("http://", "https://")) else None
    except Error:
        cookies = None
    if page.url != url:
        return BrowserPageCounts(document=None, cookies=None)
    return BrowserPageCounts(document=document, cookies=cookies)
