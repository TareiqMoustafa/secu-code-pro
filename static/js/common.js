/* طارق مصطفى · مازن عمرو */
const $ = id => document.getElementById(id);
// DOM builder: text is always set as text, never parsed as HTML.
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs))
    k.startsWith("on") ? n.addEventListener(k.slice(2), v) : n.setAttribute(k, v);
  n.append(...kids.flat().filter(k => k !== null && k !== undefined && k !== false));
  return n;
}
async function api(path, { body, headers = {}, method } = {}) {
  const res = await fetch(path, {
    method: method || (body ? "POST" : "GET"),
    headers: body ? { "Content-Type": "application/json", ...headers } : headers,
    body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) throw new Error(data.error || "تعذّر الاتصال بالخادم");
  return data;
}
const tone = score => score >= 75 ? "critical" : score >= 45 ? "suspicious" : score >= 20 ? "low" : "safe";
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
