"""Live threat feeds with atomic swap and stale-while-revalidate. Developers: طارق مصطفى · مازن عمرو"""
import concurrent.futures as cf
import os
import threading
import time

import requests

from utils import heuristics as H

_TTL = int(os.getenv("THREAT_FEED_TTL", "1800"))
_hosts, _urls = {}, {}
_last = 0.0
_lock = threading.Lock()      # one refresh at a time


def _key(url: str):
    try:
        t = H.parse_url(url)
    except H.InvalidURL:
        return None, None
    return t.host.removeprefix("www."), t.url.split("://", 1)[1].rstrip("/")


def _lines(url, headers=None):
    r = requests.get(url, headers=headers, timeout=7)
    r.raise_for_status()
    return (x.strip() for x in r.text.splitlines() if x.strip() and not x.startswith("#"))


def refresh_feeds(force: bool = False) -> dict:
    global _hosts, _urls, _last
    if not force and time.time() - _last < _TTL:
        return {"cached": True, **feed_stats()}
    if not _lock.acquire(blocking=False):
        return {"refreshing": True, **feed_stats()}
    try:
        hosts, urls = {}, {}
        key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
        feeds = [
            ("PhishingArmy", "phishing", "https://phishing.army/download/phishing_army_blocklist_extended.txt", None),
            ("URLhaus", "malware", "https://urlhaus.abuse.ch/downloads/text_online/", {"Auth-Key": key} if key else None),
            ("OpenPhish", "phishing", "https://openphish.com/feed.txt", None),
        ]
        def fetch(feed):
            try:
                return feed, list(_lines(feed[2], feed[3]))
            except requests.RequestException as e:
                print(f"[feeds] {feed[0]}: {type(e).__name__}")
                return feed, []

        with cf.ThreadPoolExecutor(3) as ex:          # parallel; map keeps priority order
            results = list(ex.map(fetch, feeds))
        for (name, kind, _, _), lines in results:
            for line in lines:
                host, full = _key(line)
                if not host:
                    continue
                info = {"source": name, "threat_type": kind}
                if name != "PhishingArmy":
                    urls[full] = info
                # shared or major platforms: never condemn the whole host for one page
                if not H.under(host, H.RULES["userContent"] + H.RULES["trusted"]) and host not in H.RULES["hostingSuffixes"]:
                    hosts[host] = info
        if hosts or urls:
            _hosts, _urls = hosts, urls
            _last = time.time()
        else:
            _last = time.time() - _TTL + 60     # retry in a minute, keep old data
        return {"cached": False, **feed_stats()}
    finally:
        _lock.release()


def _ensure():
    if time.time() - _last < _TTL:
        return
    if _hosts:
        threading.Thread(target=refresh_feeds, daemon=True).start()
    else:
        refresh_feeds()


def check_domain(domain: str):
    _ensure()
    domain = (domain or "").lower().removeprefix("www.")
    if H.under(domain, H.RULES["userContent"]):
        return None
    for d in (domain, H.registered_domain(domain) if domain else ""):
        if d in _hosts:
            return dict(_hosts[d])
    return None


def lookup(t):
    """Exact URL first, then host."""
    _ensure()
    full = t.url.split("://", 1)[1].rstrip("/")
    return dict(_urls[full]) if full in _urls else check_domain(t.host)


def feed_stats() -> dict:
    return {"domains": len(_hosts), "urls": len(_urls), "last_refresh": _last if _hosts else 0, "ttl_sec": _TTL}
