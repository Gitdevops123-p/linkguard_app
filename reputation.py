"""Google Safe Browsing lookup (Lookup API v4)."""
import logging
import os
import time

import requests

log = logging.getLogger("linkguard.reputation")

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
CACHE_SECONDS = 3600
_cache = {}

KINDS = {
    "SOCIAL_ENGINEERING": "phishing",
    "MALWARE": "malware",
    "UNWANTED_SOFTWARE": "unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "a harmful app",
}


def safe_browsing(urls):
    """Return (status, kind). Status is 'listed', 'clear', 'off' or 'unavailable'."""
    key = os.getenv("SAFE_BROWSING_KEY", "").strip()
    if not key:
        return "off", None

    cache_id = tuple(urls)
    hit = _cache.get(cache_id)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        return hit[1]

    body = {
        "client": {"clientId": "linkguard", "clientVersion": "0.2.0"},
        "threatInfo": {
            "threatTypes": list(KINDS),
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls],
        },
    }
    # Never print the exception text: for requests errors it contains the full
    # URL, and that URL contains your API key.
    try:
        reply = requests.post(ENDPOINT, params={"key": key}, json=body, timeout=5)
        reply.raise_for_status()
        matches = reply.json().get("matches", [])
    except requests.HTTPError as error:
        log.warning("Safe Browsing returned HTTP %s", error.response.status_code)
        return "unavailable", None
    except (requests.RequestException, ValueError) as error:
        log.warning("Safe Browsing failed: %s", type(error).__name__)
        return "unavailable", None

    if matches:
        result = ("listed", KINDS.get(matches[0].get("threatType"), "unsafe"))
    else:
        result = ("clear", None)
    if len(_cache) > 1000:
        _cache.clear()
    _cache[cache_id] = (time.time(), result)
    return result