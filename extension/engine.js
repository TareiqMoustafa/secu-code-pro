// Offline engine - mirrors utils/heuristics.py. المطورون: طارق مصطفى · مازن عمرو
export const under = (host, list) => list.some(d => host === d || host.endsWith("." + d));

export function parseUrl(raw) {
  let s = (raw || "").trim();
  if (/^(?!https?:)[a-z][a-z0-9+\-]*:(?!\d)/i.test(s)) return null;   // mailto:, javascript:
  if (!/^[a-z][a-z0-9+.\-]*:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const host = u.hostname.replace(/\.$/, "").replace(/^\[|\]$/g, "");
  const userinfo = !!(u.username || u.password);
  u.username = u.password = u.hash = "";
  return { url: u.href, origin: u.origin, path: u.pathname, scheme: u.protocol.slice(0, -1),
           host, port: Number(u.port) || (u.protocol === "https:" ? 443 : 80), userinfo };
}

export const isIp = h => h.includes(":") || /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/.test(h);

export function isLocal(h) {
  return (!h.includes(".") && !h.includes(":")) || /\.(local|lan|home|internal|localhost)$/.test(h) || h === "::1" ||
    /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h) || /^f[cde][0-9a-f]{2}:/.test(h);
}

export function registeredDomain(R, host) {
  if (isIp(host)) return host;
  const p = host.split(".");
  const n = [...R.multiSuffixes, ...R.hostingSuffixes].includes(p.slice(-2).join(".")) ? 3 : 2;
  return p.slice(-n).join(".");
}

export const isUserContent = (R, h) => under(h, R.userContent) || under(h, R.hostingSuffixes);
export const isTrusted = (R, t) =>
  !t.userinfo && [80, 443].includes(t.port) && under(t.host, R.trusted) && !isUserContent(R, t.host);

function distance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i && j ? 0 : i + j)));
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++) {
      d[i][j] = Math.min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + (a[i-1] !== b[j-1] ? 1 : 0));
      if (i > 1 && j > 1 && a[i-1] === b[j-2] && a[i-2] === b[j-1]) d[i][j] = Math.min(d[i][j], d[i-2][j-2] + 1);
    }
  return d[a.length][b.length];
}

const deleet = s => s.replace(/[01357@]/g, c => ({ 0: "o", 1: "l", 3: "e", 5: "s", 7: "t", "@": "a" })[c])
  .replaceAll("rn", "m").replaceAll("vv", "w");

function brandSignal(R, host) {
  const official = Object.values(R.brands).flat();
  if (under(host, official)) return null;
  for (const d of official)
    if (new RegExp("(^|[.\\-])" + d.replaceAll(".", "\\.") + "[.\\-]").test(host))
      return ["fake_domain", 75, `يضع النطاق الرسمي ${d} داخل عنوان مزيف`];
  const reg = registeredDomain(R, host);
  const [sld, ...rest] = reg.split(".");
  const tokens = host.split(/[.\-]/).filter(Boolean);
  const brands = Object.keys(R.brands);
  for (const b of brands)
    for (const t of tokens)
      if (t !== b && (deleet(t) === b || (b.length >= 6 && distance(t, b) === 1 && t !== b + "s")))
        return ["typosquat", 65, `اسم يقلّد «${b}» بتغيير طفيف في الحروف`];
  for (const b of brands)
    if (tokens.includes(b)) {
      if (sld === b && !R.suspiciousTlds.includes(rest.at(-1)) && !R.hostingSuffixes.includes(reg)) continue;
      return ["brand", 35, `يستخدم اسم «${b}» خارج نطاقه الرسمي`];
    }
  return null;
}

export function inspect(R, t) {
  const out = [], host = t.host, add = (...x) => out.push(x);
  if (t.userinfo) add("userinfo", 55, "رمز @ في الرابط يخفي الوجهة الحقيقية");
  if (isIp(host)) add("ip_host", 40, "العنوان رقم IP وليس اسم موقع");
  else {
    const labels = host.split("."), tld = labels.at(-1);
    if (labels.some(x => x.startsWith("xn--"))) add("idn", 40, "نطاق بحروف دولية قد يقلّد موقعاً معروفاً");
    const sig = brandSignal(R, host);
    if (sig) add(...sig);
    if (R.suspiciousTlds.includes(tld)) add("tld", 20, `امتداد .${tld} شائع في الاحتيال`);
    if (labels.length - registeredDomain(R, host).split(".").length >= 3) add("subdomains", 15, "عدد كبير من النطاقات الفرعية");
    if (host.split("-").length > 3) add("hyphens", 15, "شرطات كثيرة في اسم النطاق");
    if (host.split(/[.\-]/).some(x => R.keywords.includes(x))) add("keywords", 15, "كلمات استدراج في اسم النطاق");
    if (under(host, R.shorteners)) add("shortener", 25, "رابط مختصر يخفي الوجهة");
    if (under(host, R.hostingSuffixes)) add("hosting", 10, "مستضاف على منصة مجانية يمكن لأي شخص النشر عليها");
  }
  if (t.scheme === "http") add("http", 20, "اتصال غير مشفّر (HTTP)");
  if (![80, 443].includes(t.port)) add("port", 15, `منفذ غير معتاد (${t.port})`);
  const ext = t.path.split("/").at(-1).toLowerCase().match(/\.([a-z0-9]+)$/);
  if (ext && R.dangerousExt.includes(ext[1])) add("download", 40, `ينزّل ملفاً تنفيذياً (.${ext[1]})`);
  if (t.url.length > 150) add("long", 10, "رابط طويل بشكل غير معتاد");
  return out;
}

export const combine = points =>
  Math.floor((1 - points.reduce((r, p) => r * (1 - Math.min(Math.max(p, 0), 99) / 100), 1)) * 100 + 0.5);

export const level = s => s >= 75 ? ["critical", "خطير"] : s >= 45 ? ["suspicious", "مشبوه"]
  : s >= 20 ? ["low", "خطورة منخفضة"] : ["safe", "لا تهديدات معروفة"];
