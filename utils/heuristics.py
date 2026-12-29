"""Offline URL heuristics. Mirrored in extension/engine.js (tests/test_parity.py).
Developers: طارق مصطفى · مازن عمرو"""
import ipaddress
import json
import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

with open(os.path.join(os.path.dirname(__file__), "rules.json"), encoding="utf-8") as f:
    RULES = json.load(f)

_SENSITIVE = re.compile(r"token|key|pass|pwd|secret|session|sid|auth|code|otp|email|sig", re.I)


class InvalidURL(ValueError):
    pass


@dataclass
class Target:
    url: str          # normalized, no userinfo/fragment, secrets redacted
    scheme: str
    host: str         # ASCII (punycode)
    port: int
    path: str
    userinfo: bool


def parse_url(raw: str) -> Target:
    s = (raw or "").strip().replace("\\", "/")   # browsers treat \ as /
    if not s or len(s) > 2048 or any(c.isspace() or ord(c) < 32 for c in s):
        raise InvalidURL("رابط غير صالح")
    if not re.match(r"^[a-z][a-z0-9+.\-]*://", s, re.I):
        s = "https://" + s
    try:
        p = urlsplit(s)
        port = p.port
        host = (p.hostname or "").rstrip(".").lower()
        if not host.isascii():
            host = host.encode("idna").decode()
    except (ValueError, UnicodeError):
        raise InvalidURL("رابط غير صالح")
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not host or ("." not in host and not is_ip(host)):
        raise InvalidURL("يُقبل فقط رابط http/https باسم نطاق صحيح")
    default = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if port and port != default:
        netloc += f":{port}"
    query = urlencode([(k, "redacted" if _SENSITIVE.search(k) else v)
                       for k, v in parse_qsl(p.query, keep_blank_values=True)])
    url = urlunsplit((scheme, netloc, p.path or "/", query, ""))
    return Target(url, scheme, host, port or default, p.path or "/", "@" in p.netloc)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host))


def under(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def registered_domain(host: str) -> str:
    if is_ip(host):
        return host
    parts = host.split(".")
    suffixes = RULES["multiSuffixes"] + RULES["hostingSuffixes"]
    n = 3 if ".".join(parts[-2:]) in suffixes else 2
    return ".".join(parts[-n:])


def is_user_content(host: str) -> bool:
    return under(host, RULES["userContent"]) or under(host, RULES["hostingSuffixes"])


def is_trusted(t: Target) -> bool:
    return (not t.userinfo and t.port in (80, 443)
            and under(t.host, RULES["trusted"]) and not is_user_content(t.host))


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (adjacent transposition = 1)."""
    d = [[i + j if not i * j else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] != b[j-1]))
            if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + 1)
    return d[-1][-1]


def _deleet(s: str) -> str:
    return s.translate(str.maketrans("01357@", "olesta")).replace("rn", "m").replace("vv", "w")


def _brand_signal(host: str):
    brands = RULES["brands"]
    official = [d for ds in brands.values() for d in ds]
    if under(host, official):
        return None
    for d in official:
        if re.search(r"(^|[.\-])" + re.escape(d) + r"[.\-]", host):
            return ("fake_domain", 75, f"يضع النطاق الرسمي {d} داخل عنوان مزيف")
    reg = registered_domain(host)
    sld, _, tld = reg.partition(".")
    tokens = [x for x in re.split(r"[.\-]", host) if x]
    for brand in brands:
        for tok in tokens:
            if tok != brand and (_deleet(tok) == brand or
                                 (len(brand) >= 6 and _distance(tok, brand) == 1 and tok != brand + "s")):
                return ("typosquat", 65, f"اسم يقلّد «{brand}» بتغيير طفيف في الحروف")
    for brand in brands:
        if brand in tokens:
            if sld == brand and tld.split(".")[-1] not in RULES["suspiciousTlds"] and reg not in RULES["hostingSuffixes"]:
                continue    # e.g. brand.de - regional domain
            return ("brand", 35, f"يستخدم اسم «{brand}» خارج نطاقه الرسمي")
    return None


def inspect(t: Target) -> list:
    """Return [(id, points 0-100, arabic reason)]."""
    out, host = [], t.host
    add = lambda i, p, m: out.append((i, p, m))
    ip = is_ip(host)
    if t.userinfo:
        add("userinfo", 55, "رمز @ في الرابط يخفي الوجهة الحقيقية")
    if ip:
        add("ip_host", 40, "العنوان رقم IP وليس اسم موقع")
    else:
        labels = host.split(".")
        if any(x.startswith("xn--") for x in labels):
            add("idn", 40, "نطاق بحروف دولية قد يقلّد موقعاً معروفاً")
        sig = _brand_signal(host)
        if sig:
            add(*sig)
        if labels[-1] in RULES["suspiciousTlds"]:
            add("tld", 20, f"امتداد .{labels[-1]} شائع في الاحتيال")
        if len(labels) - len(registered_domain(host).split(".")) >= 3:
            add("subdomains", 15, "عدد كبير من النطاقات الفرعية")
        if host.count("-") >= 3:
            add("hyphens", 15, "شرطات كثيرة في اسم النطاق")
        if set(re.split(r"[.\-]", host)) & set(RULES["keywords"]):
            add("keywords", 15, "كلمات استدراج في اسم النطاق")
        if under(host, RULES["shorteners"]):
            add("shortener", 25, "رابط مختصر يخفي الوجهة")
        if under(host, RULES["hostingSuffixes"]):
            add("hosting", 10, "مستضاف على منصة مجانية يمكن لأي شخص النشر عليها")
    if t.scheme == "http":
        add("http", 20, "اتصال غير مشفّر (HTTP)")
    if t.port not in (80, 443):
        add("port", 15, f"منفذ غير معتاد ({t.port})")
    ext = t.path.rsplit("/", 1)[-1].lower().rpartition(".")
    if ext[1] and ext[2] in RULES["dangerousExt"]:
        add("download", 40, f"ينزّل ملفاً تنفيذياً (.{ext[2]})")
    if len(t.url) > 150:
        add("long", 10, "رابط طويل بشكل غير معتاد")
    return out


def combine(points) -> int:
    """Noisy-OR: independent evidence accumulates; clean results never dilute it."""
    rest = 1.0
    for p in points:
        rest *= 1 - min(max(p, 0), 99) / 100
    return int((1 - rest) * 100 + 0.5)


def level(score: int):
    if score >= 75:
        return "critical", "خطير"
    if score >= 45:
        return "suspicious", "مشبوه"
    if score >= 20:
        return "low", "خطورة منخفضة"
    return "safe", "لا تهديدات معروفة"
