let token = sessionStorage.getItem("sc_admin") || "";
localStorage.removeItem("sc_admin_token");     // old persistent copy
const admin = (path, opts = {}) => api(path, { ...opts, headers: { "X-Admin-Token": token } });
const act = async (fn) => { try { await fn(); await load(); } catch (e) { $("error").textContent = e.message; } };

async function load() {
  $("error").textContent = "";
  const [d, r, h] = await Promise.all([admin("/api/admin/stats"), admin("/api/community/reports?status=pending"), admin("/api/history?limit=30")]);
  $("login").hidden = true;
  $("panel").hidden = false;
  $("stats").replaceChildren(...[["فحوصات", d.total_scans], ["تهديدات", d.threats_detected], ["حرجة", d.critical_count]]
    .map(([l, n]) => el("span", { class: "pill" }, `${l}: ${n}`)));
  const moderate = (id, status, add_blacklist) => act(() => admin("/api/community/moderate", { body: { id, status, add_blacklist } }));
  $("reports").replaceChildren(...(r.reports.length ? r.reports.map(x => el("div", { class: "card stack" },
    el("strong", { class: "ltr" }, x.url), el("span", { class: "muted" }, `${x.reason} - ${x.details || ""}`),
    el("div", { class: "row" },
      el("button", { class: "btn primary", onclick: () => moderate(x.id, "approved", true) }, "قبول وحجب النطاق"),
      el("button", { class: "btn", onclick: () => moderate(x.id, "rejected", false) }, "رفض"))))
    : [el("p", { class: "muted" }, "لا بلاغات معلّقة")]));
  const row = (kind, domain, note) => el("tr", {}, el("td", { class: "ltr" }, domain), el("td", { class: "muted" }, note),
    el("td", {}, el("button", { class: "btn", onclick: () => act(() => admin("/api/admin/" + kind, { method: "DELETE", body: { domain } })) }, "حذف")));
  $("lists").replaceChildren(...Object.entries(d.blacklist).map(([k, v]) => row("blacklist", k, "سوداء · " + v)),
    ...d.whitelist.map(k => row("whitelist", k, "بيضاء")));
  $("history").replaceChildren(...h.history.map(i => el("tr", { class: tone(i.risk_score) },
    el("td", { class: "ltr" }, i.domain), el("td", { class: "tone" }, String(i.risk_score)),
    el("td", {}, el("a", { href: "/r/" + i.report_id }, "التقرير")))));
}

$("login").onsubmit = async e => {
  e.preventDefault();
  token = $("token").value.trim();
  try { await load(); sessionStorage.setItem("sc_admin", token); $("token").value = ""; }
  catch (err) { $("error").textContent = err.message; }
};
$("add").onsubmit = e => {
  e.preventDefault();
  act(async () => { await admin("/api/admin/" + $("kind").value, { body: { domain: $("domain").value } }); $("domain").value = ""; });
};
$("logout").onclick = () => { sessionStorage.removeItem("sc_admin"); location.reload(); };
if (token) load().catch(() => sessionStorage.removeItem("sc_admin"));
