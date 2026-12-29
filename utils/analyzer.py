"""SecuCode Pro 3.0 - analysis engine. Developers: طارق مصطفى · مازن عمرو"""
import base64
import concurrent.futures as cf
import html
import os
import re
import threading
import time
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

import requests

from utils import heuristics as H
from utils import security, storage, threat_feeds

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
GSB_API_KEY = os.getenv("GSB_API_KEY", "").strip()
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "").strip()
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
ENGINE = "SecuCode-Pro-3.0"
BUDGET = 8.5          # seconds for all sources together
CACHE_TTL = 600

_pool = cf.ThreadPoolExecutor(max_workers=24)
_cache, _cache_lock = {}, threading.Lock()


def clear_cache():
    with _cache_lock:
        _cache.clear()


def _src(name, status="unavailable", score=0, **details):
    return {"source": name, "status": status, "score": score, "details": details, "error": None}


def check_virustotal(url, submit):
    if not VT_API_KEY:
        return _src("VirusTotal")
    head = {"x-apikey": VT_API_KEY}
    uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=head, timeout=6)
    if r.status_code == 404:
        if submit:   # manual scans only: auto scans never publish users' URLs
            requests.post("https://www.virustotal.com/api/v3/urls", headers=head, data={"url": url}, timeout=4)
        return _src("VirusTotal", "unknown", note="غير موجود في قاعدة البيانات بعد")
    if r.status_code != 200:
        return _src("VirusTotal")
    st = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
    score = 92 if mal >= 3 else 60 if mal == 2 else 35 if mal == 1 else min(30, sus * 10)
    return _src("VirusTotal", "threat_found" if mal >= 3 else "ok", score, malicious=mal, suspicious=sus)


def check_gsb(url):
    if not GSB_API_KEY:
        return _src("Google Safe Browsing")
    r = requests.post(
        "https://safebrowsing.googleapis.com/v4/threatMatches:find", params={"key": GSB_API_KEY}, timeout=5,
        json={"client": {"clientId": "secucode-pro", "clientVersion": "3.0"},
              "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                             "POTENTIALLY_HARMFUL_APPLICATION"],
                             "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                             "threatEntries": [{"url": url}]}})
    if r.status_code != 200:
        return _src("Google Safe Browsing")
    m = r.json().get("matches", [])
    if m:
        return _src("Google Safe Browsing", "threat_found", 95, threat_types=sorted({x.get("threatType") for x in m}))
    return _src("Google Safe Browsing", "clean")


def check_urlhaus(url):
    if not URLHAUS_AUTH_KEY:
        return _src("URLhaus")
    r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                      headers={"Auth-Key": URLHAUS_AUTH_KEY}, timeout=5)
    data = r.json() if r.status_code == 200 else {}
    if data.get("query_status") == "ok":
        return _src("URLhaus", "threat_found", 92, threat=data.get("threat"), url_status=data.get("url_status"))
    return _src("URLhaus", "clean") if data.get("query_status") == "no_results" else _src("URLhaus")


def check_abuseipdb(host):
    if not ABUSEIPDB_KEY:
        return _src("AbuseIPDB")
    ip = security.resolve_public(host)
    r = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=5,
                     headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                     params={"ipAddress": ip, "maxAgeInDays": 90})
    if r.status_code != 200:
        return _src("AbuseIPDB")
    d = r.json()["data"]
    conf = 0 if d.get("isWhitelisted") else d.get("abuseConfidenceScore", 0)
    return _src("AbuseIPDB", "ok", int(conf * 0.6), abuse_confidence=conf,
                total_reports=d.get("totalReports", 0), country=d.get("countryCode"))


def check_age(host):
    name = "عمر النطاق (RDAP)"
    if H.is_ip(host) or H.under(host, H.RULES["hostingSuffixes"]):
        return _src(name)
    r = requests.get(f"https://rdap.org/domain/{H.registered_domain(host)}", timeout=5)
    if r.status_code != 200:
        return _src(name)
    created = next((e.get("eventDate") for e in r.json().get("events", [])
                    if e.get("eventAction") == "registration"), None)
    if not created:
        return _src(name)
    days = (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
    score = 50 if days < 7 else 35 if days < 30 else 15 if days < 90 else 0
    findings = [f"نطاق مسجّل منذ {days} يوم فقط"] if score else []
    return _src(name, "ok", score, age_days=days, findings=findings)


def check_tls(t):
    name = "شهادة SSL/TLS"
    if t.scheme != "https":
        return _src(name)
    try:
        d = security.tls_info(t.host, t.port)
    except security.ssl.SSLCertVerificationError:
        return _src(name, "ok", 55, findings=["شهادة الموقع غير صالحة"])
    return _src(name, "ok", 0, findings=[], **d)


def _page_findings(t, page):
    """Content signals chosen for low false-positive rate."""
    body, final = page["text"], H.parse_url(page["final_url"])
    reg = H.registered_domain(final.host)
    found = []
    has_pwd = bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", body, re.I))
    if has_pwd:
        if final.scheme == "http":
            found.append((45, "يطلب كلمة مرور عبر اتصال غير مشفّر"))
        for action in re.findall(r"<form[^>]+action\s*=\s*[\"']([^\"']+)", body, re.I):
            dest = urlsplit(urljoin(page["final_url"], html.unescape(action))).hostname
            if dest and H.registered_domain(dest) != reg:
                found.append((60, f"يرسل كلمة المرور إلى نطاق آخر ({dest})"))
                break
        title = re.search(r"<title[^>]*>(.{0,200}?)</title>", body, re.I | re.S)
        words = set(re.findall(r"[a-z]+", title.group(1).lower())) if title else set()
        for brand, official in H.RULES["brands"].items():
            if brand in words and not H.under(final.host, official) and reg.split(".")[0] != brand:
                found.append((55, f"صفحة دخول تدّعي أنها «{brand}» على نطاق آخر"))
                break
    if re.search(r"eval\s*\(\s*(atob|unescape)\s*\(|document\.write\s*\(\s*unescape", body):
        found.append((30, "كود مشوّش لإخفاء سلوك الصفحة"))
    if "attachment" in page["headers"].get("Content-Disposition", "") and re.search(
            r"\.(%s)\b" % "|".join(H.RULES["dangerousExt"]), page["headers"]["Content-Disposition"], re.I):
        found.append((45, "يبدأ تنزيل ملف تنفيذي تلقائياً"))
    if H.registered_domain(final.host) != H.registered_domain(t.host):
        found += [(p, f"الوجهة النهائية: {m}") for _, p, m in H.inspect(final)]
    return found


def check_page(t):
    name = "تحليل محتوى الصفحة"
    page = security.safe_get(t.url, timeout=4)
    found = _page_findings(t, page)
    return _src(name, "ok", H.combine(p for p, _ in found), findings=[m for _, m in found],
                final_url=page["final_url"], status_code=page["status"], redirects=len(page["chain"]) - 1)


def _run_sources(t, submit):
    jobs = {
        "VirusTotal": (check_virustotal, t.url, submit), "Google Safe Browsing": (check_gsb, t.url),
        "URLhaus": (check_urlhaus, t.url), "AbuseIPDB": (check_abuseipdb, t.host),
        "تحليل محتوى الصفحة": (check_page, t), "عمر النطاق (RDAP)": (check_age, t.host),
        "شهادة SSL/TLS": (check_tls, t),
    }
    futures = {_pool.submit(*job): name for name, job in jobs.items()}
    done, _ = cf.wait(futures, timeout=BUDGET)
    out = []
    for f, name in futures.items():
        if f not in done:
            f.cancel()
            out.append(_src(name, "timeout"))
        elif f.exception():
            status = "blocked" if isinstance(f.exception(), security.BlockedAddress) else "error"
            out.append(_src(name, status))
        else:
            out.append(f.result())
    return out


def _report(t, score, key, summary, sources, reasons, confidence):
    lvl, label = H.level(score)
    return {
        "success": True, "url": t.url, "domain": t.host.removeprefix("www."), "ip": None,
        "risk_score": score, "points": score, "risk_level": lvl, "risk_label": label,
        "violation_key": key, "summary": summary, "reasons": reasons, "confidence": confidence,
        "sources": sources, "available_sources": sum(s["status"] in ("ok", "clean", "threat_found", "trusted") for s in sources),
        "screenshot": "https://s0.wp.com/mshots/v1/" + quote(t.url, safe="") + "?w=900&h=520",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "engine": ENGINE,
    }


def _analyze(t, mode):
    host = t.host.removeprefix("www.")
    blocked = storage.is_blacklisted(host)
    if blocked:
        return _report(t, 100, "BLACKLISTED", "النطاق في القائمة السوداء.",
                       [_src("القائمة السوداء", "threat_found", 100, reason=blocked)], [blocked], "high")
    hit = threat_feeds.lookup(t)
    if hit:
        return _report(t, 98, "THREAT_FEED", "الرابط مُدرج في قوائم التهديدات الحية.",
                       [_src("قوائم التهديدات · " + hit["source"], "threat_found", 98, threat=hit["threat_type"])],
                       [f"مُبلّغ عنه كـ {hit['threat_type']}"], "high")
    if storage.is_whitelisted(host) or H.is_trusted(t):
        return _report(t, 0, "TRUSTED", "موقع موثوق.", [_src("القائمة البيضاء", "trusted")], [], "high")

    signals = H.inspect(t)
    sources = _run_sources(t, submit=mode == "manual")
    by_reason = [m for _, _, m in signals]
    for s in sources:
        if s["score"] >= 15:
            by_reason += s["details"].get("findings") or [f"{s['source']}: إشارة خطر"]
    score = H.combine([p for _, p, _ in signals] + [s["score"] for s in sources])
    if any(s["status"] == "threat_found" for s in sources):
        score = max(score, 90)

    reputation = sum(s["source"] in ("VirusTotal", "Google Safe Browsing", "URLhaus")
                     and s["status"] in ("ok", "clean", "threat_found") for s in sources)
    reputation += bool(threat_feeds.feed_stats()["domains"])
    confidence = "high" if reputation >= 2 else "medium" if reputation else "low"
    if score >= 45:
        summary = "ظهرت مؤشرات خطر. لا تُدخل أي بيانات قبل التأكد من الموقع."
    elif confidence == "low":
        summary = "لم تظهر مؤشرات خطر، لكن مصادر السمعة غير متاحة: النتيجة محدودة."
    else:
        summary = "لم تظهر تهديدات معروفة. هذا لا يضمن أمان الموقع بشكل مطلق."
    return _report(t, score, {"critical": "MALICIOUS", "suspicious": "SUSPICIOUS", "low": "LOW"}.get(H.level(score)[0], "CLEAN"),
                   summary, sources, list(dict.fromkeys(by_reason)), confidence)


def _notify(res):
    if not (TELEGRAM_TOKEN and TELEGRAM_CHAT_ID) or res["risk_score"] < 45:
        return
    try:
        requests.post(f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage", timeout=2,
                      json={"chat_id": TELEGRAM_CHAT_ID,
                            "text": f"SecuCode Pro\n{res['domain']}\n{res['risk_score']}% - {res['risk_label']}"})
    except requests.RequestException:
        pass


def analyze_url(url: str, mode: str = "manual") -> dict:
    try:
        t = H.parse_url(url)
    except H.InvalidURL as e:
        return {"success": False, "error": str(e), "risk_score": 0, "risk_level": "unknown"}
    key = (t.url, t.userinfo, mode)
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return {**hit[1], "cached": True}
    res = _analyze(t, mode)
    with _cache_lock:
        if len(_cache) >= 500:
            _cache.pop(next(iter(_cache)))
        _cache[key] = (time.time(), res)
    _notify(res)
    return res          # same object as cached, so report_id is remembered
