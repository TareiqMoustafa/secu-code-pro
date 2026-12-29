"""SecuCode Pro 3.0 - Developers: طارق مصطفى (Tarek Mostafa) · مازن عمرو (Mazen Amro)"""
import hmac
import os
from functools import wraps
from html import escape

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException

load_dotenv()

from utils import storage, threat_feeds                       # noqa: E402
from utils.analyzer import analyze_url, clear_cache           # noqa: E402
from utils.security import limiter                            # noqa: E402

VERSION = "3.0.0"
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "").strip()
if ADMIN_TOKEN == "SecuCode_Admin_2026_ChangeMe":             # published example value
    ADMIN_TOKEN = ""

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

PUBLIC_CORS = ("/analyze", "/api/analyze", "/api/health", "/api/stats", "/api/badge", "/api/community/report")
CSP = ("default-src 'self'; script-src 'self' https://unpkg.com; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
       "img-src 'self' data: https://s0.wp.com; connect-src 'self'; object-src 'none'; "
       "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def client_ip():
    return request.headers.get("X-Real-IP") or request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?"


def fail(message, code=400):
    return jsonify({"success": False, "error": message}), code


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def text(data, key, default=""):
    v = data.get(key)
    return v.strip() if isinstance(v, str) else default


def limit(name, per_minute):
    def wrap(f):
        @wraps(f)
        def inner(*a, **k):
            if request.method != "OPTIONS" and not limiter.allow(f"{name}:{client_ip()}", per_minute):
                return fail("طلبات كثيرة، انتظر دقيقة", 429)
            return f(*a, **k)
        return inner
    return wrap


def require_admin(f):
    @wraps(f)
    def inner(*a, **k):
        key = f"admin-fail:{client_ip()}"
        if not limiter.allow(key, 10, 300, record=False):
            return fail("محاولات كثيرة، انتظر 5 دقائق", 429)
        given = request.headers.get("X-Admin-Token", "")
        if not ADMIN_TOKEN or not hmac.compare_digest(given.encode(), ADMIN_TOKEN.encode()):
            limiter.allow(key, 10, 300)
            return fail("رمز الإدارة غير صحيح", 401)
        return f(*a, **k)
    return inner


@app.after_request
def harden(res):
    h = res.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    h["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
    if request.path in PUBLIC_CORS:
        h["Access-Control-Allow-Origin"] = "*"
        h["Access-Control-Allow-Headers"] = "Content-Type"
        h["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return res


@app.errorhandler(Exception)
def on_error(e):
    if isinstance(e, HTTPException):
        return e
    app.logger.exception("unhandled")
    return fail("خطأ داخلي", 500)


# Pages
PAGES = {"/": "index", "/bulk": "bulk", "/threats": "threats", "/report-url": "report_url",
         "/docs": "docs", "/api/docs": "docs", "/protect": "protect", "/admin": "admin", "/api/index": "index"}
for _path, _name in PAGES.items():
    app.add_url_rule(_path, endpoint=_path, view_func=lambda n=_name: render_template(f"{n}.html", page=n))


@app.route("/r/<report_id>")
@app.route("/report/<report_id>")
def public_report(report_id):
    return render_template("report.html", report=storage.get_report(report_id), report_id=report_id, page="report")


@app.route("/robots.txt")
@app.route("/sitemap.xml")
@app.route("/sw.js")
def root_static():
    return send_from_directory(app.static_folder, request.path.lstrip("/"))


# API
def scan_and_store(url, mode="manual"):
    result = analyze_url(url, mode)
    # auto scans from the extension are stored only when risky (privacy)
    if result.get("success") and not result.get("cached") and (mode == "manual" or result["risk_score"] >= 45):
        try:
            result["report_id"] = storage.add_scan(result)
        except Exception:
            app.logger.exception("store failed")
    return result


@app.route("/analyze", methods=["POST"])
@app.route("/api/analyze", methods=["POST"])
@limit("analyze", 60)
def analyze():
    data = body()
    url = text(data, "link") or text(data, "url")
    if not url:
        return fail("أدخل رابطاً")
    result = scan_and_store(url, "auto" if data.get("mode") == "auto" else "manual")
    return jsonify(result), 200 if result.get("success") else 400


@app.route("/api/bulk", methods=["POST"])
@limit("bulk", 4)
def bulk():
    urls = body().get("urls")
    if isinstance(urls, str):
        urls = urls.replace(",", "\n").splitlines()
    urls = [u.strip() for u in urls or [] if isinstance(u, str) and u.strip()][:8]
    if not urls:
        return fail("أدخل من 1 إلى 8 روابط")
    results = [scan_and_store(u) for u in urls]
    levels = [r.get("risk_level") for r in results]
    return jsonify({"success": True, "count": len(results), "results": results, "summary": {
        "critical": levels.count("critical"), "suspicious": levels.count("suspicious"),
        "safe": levels.count("safe") + levels.count("low")}})


@app.route("/api/health")
def health():
    db, stats = storage.db_status(), storage.get_stats()
    return jsonify({"status": "ok", "service": "SecuCode Pro", "version": VERSION,
                    "database": db.get("backend"), "connected": db.get("connected"),
                    **{k: stats.get(k) for k in ("total_scans", "threats_detected", "safe_count")}})


@app.route("/api/stats")
def stats_api():
    return jsonify({"success": True, **storage.get_stats()})


@app.route("/api/history")
@require_admin
def history():
    n = max(1, min(request.args.get("limit", 40, type=int), 100))
    items = storage.get_history(limit=n, domain=request.args.get("domain"))
    return jsonify({"success": True, "count": len(items), "history": items})


@app.route("/api/report/<report_id>")
def get_report(report_id):
    item = storage.get_report(report_id)
    return jsonify({"success": True, "report": item}) if item else fail("التقرير غير موجود", 404)


@app.route("/api/domain/<domain>")
@limit("domain", 30)
def domain_intel(domain):
    domain = domain.lower().removeprefix("www.")
    hist = [{k: h.get(k) for k in ("risk_score", "risk_level", "timestamp")}
            for h in storage.get_history(limit=20, domain=domain)]
    return jsonify({"success": True, "domain": domain, "feed_match": threat_feeds.check_domain(domain),
                    "blacklisted": bool(storage.is_blacklisted(domain)),
                    "whitelisted": storage.is_whitelisted(domain), "scan_history": hist, "scan_count": len(hist)})


@app.route("/api/badge")
@limit("badge", 120)
def badge():
    domain = (request.args.get("domain") or request.args.get("d") or "").strip().lower()
    domain = domain.split("://")[-1].split("/")[0].removeprefix("www.")[:253]
    color, label, score = "#64748b", "NOT SCANNED", None
    if domain and (storage.is_blacklisted(domain) or threat_feeds.check_domain(domain)):
        color, label, score = "#ef4444", "THREAT", 98
    elif domain:
        hist = storage.get_history(limit=1, domain=domain)
        if hist:
            score = hist[0].get("risk_score") or 0
            color, label = (("#ef4444", "HIGH RISK") if score >= 75 else ("#f59e0b", "SUSPICIOUS")
                            if score >= 45 else ("#10b981", "NO THREATS"))
    shown = escape(domain[:24] or "secucode")
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="280" height="56" font-family="Arial,sans-serif">'
           f'<rect width="280" height="56" rx="10" fill="#0f172a"/><rect width="6" height="56" rx="3" fill="{color}"/>'
           f'<text x="18" y="23" fill="#94a3b8" font-size="9" font-weight="700">SECUCODE PRO</text>'
           f'<text x="18" y="41" fill="#f1f5f9" font-size="13" font-weight="700">{shown}</text>'
           f'<text x="265" y="26" text-anchor="end" fill="{color}" font-size="10" font-weight="700">{label}</text>'
           f'<text x="265" y="42" text-anchor="end" fill="#e2e8f0" font-size="10">{"-" if score is None else score}</text></svg>')
    return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control": "public, max-age=300"})


@app.route("/api/threats/public")
def threats_public():
    return jsonify({"success": True, **storage.public_threat_stats()})


@app.route("/api/feeds/status")
def feeds_status():
    return jsonify({"success": True, **threat_feeds.feed_stats()})


@app.route("/api/community/report", methods=["POST"])
@limit("report", 5)
def community_report():
    d = body()
    if not text(d, "url"):
        return fail("أدخل الرابط")
    res = storage.add_community_report(text(d, "url")[:2048], text(d, "reason"), text(d, "details"), text(d, "reporter"))
    return jsonify(res), 200 if res.get("success") else 400


# Admin
@app.route("/api/community/reports")
@require_admin
def community_reports():
    items = storage.get_community_reports(status=request.args.get("status"), limit=100)
    return jsonify({"success": True, "count": len(items), "reports": items})


@app.route("/api/community/moderate", methods=["POST"])
@require_admin
def moderate():
    d = body()
    if not isinstance(d.get("id"), int):
        return fail("id required")
    ok = storage.moderate_report(d["id"], text(d, "status", "pending"), add_blacklist=bool(d.get("add_blacklist")))
    clear_cache()
    return jsonify({"success": ok})


@app.route("/api/admin/lists")
@app.route("/api/admin/stats")
@require_admin
def admin_stats():
    lists = storage.get_lists()
    return jsonify({"success": True, **storage.get_stats(), **lists, "lists": lists})


@app.route("/api/admin/<any(blacklist, whitelist):kind>", methods=["POST", "DELETE"])
@require_admin
def admin_list(kind):
    d = body()
    domain = text(d, "domain").lower().split("://")[-1].split("/")[0]
    if not domain or any(c in domain for c in "<>\"' "):
        return fail("نطاق غير صالح")
    if request.method == "DELETE":
        ok = getattr(storage, f"remove_from_{kind}")(domain)
    elif kind == "blacklist":
        ok = storage.add_to_blacklist(domain, text(d, "reason") or "Manual")
    else:
        ok = storage.add_to_whitelist(domain)
    clear_cache()
    return jsonify({"success": ok, "domain": domain})


@app.route("/api/feeds/refresh", methods=["POST"])
@require_admin
def feeds_refresh():
    return jsonify({"success": True, **threat_feeds.refresh_feeds(force=True)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", 5000)), debug=os.getenv("FLASK_DEBUG") == "1")
