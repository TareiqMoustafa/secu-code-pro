const KEY = "sc_history";
const STATUS = { ok: "تم", clean: "نظيف", trusted: "موثوق", threat_found: "تهديد", unavailable: "غير مفعّل",
  unknown: "غير معروف", error: "تعذّر", timeout: "انتهت المهلة", blocked: "محجوب" };
const load = () => { try { return JSON.parse(localStorage.getItem(KEY)) || []; } catch { return []; } };
const save = items => { try { localStorage.setItem(KEY, JSON.stringify(items.slice(0, 30))); } catch {} };

function renderHistory() {
  const items = load();
  $("history").replaceChildren(...(items.length ? items.map(i => el("tr", { class: tone(i.score) },
    el("td", { class: "ltr" }, i.domain), el("td", { class: "tone" }, `${i.score} · ${i.label}`),
    el("td", {}, i.id ? el("a", { href: "/r/" + i.id }, "التقرير") : "")))
    : [el("tr", {}, el("td", { class: "muted" }, "لا فحوصات بعد. سجلك لا يغادر جهازك."))]));
}

function render(d) {
  const c = tone(d.risk_score);
  const conf = { high: "ثقة عالية", medium: "ثقة متوسطة", low: "تغطية محدودة" }[d.confidence];
  const gauge = el("div", { class: "gauge", role: "img", "aria-label": `درجة الخطر ${d.risk_score} من 100` }, el("span", {}, String(d.risk_score)));
  gauge.style.setProperty("--p", d.risk_score);
  const shot = el("img", { class: "shot", src: d.screenshot, alt: "معاينة آمنة للصفحة", loading: "lazy", onerror: e => e.target.remove() });
  $("result").replaceChildren(
    el("div", { class: `card verdict ${c} row` }, gauge, el("div", { class: "grow" },
      el("h2", { class: "tone" }, d.risk_label), el("p", {}, d.summary), el("p", { class: "muted ltr" }, d.url),
      el("div", { class: "row" }, el("span", { class: "pill" }, conf),
        d.report_id ? el("a", { class: "btn", href: "/r/" + d.report_id }, "التقرير ومشاركته") : null))),
    d.reasons.length ? el("div", { class: "card stack" }, el("h2", {}, "لماذا هذا الحكم؟"),
      el("ul", { class: "list" }, d.reasons.map(r => el("li", {}, r)))) : "",
    el("div", { class: "grid" }, d.sources.filter(s => s.status !== "unavailable").map(s => el("div", { class: `card ${tone(s.score)}` },
      el("div", { class: "row between" }, el("strong", {}, s.source), el("span", { class: "pill" }, STATUS[s.status] || s.status)),
      el("p", { class: "muted" }, (s.details.findings || []).join(" · ") || (s.score ? `درجة ${s.score}` : "-"))))),
    d.sources.some(s => s.status === "unavailable")
      ? el("p", { class: "muted" }, "لم تشارك في هذا الفحص: " + d.sources.filter(s => s.status === "unavailable").map(s => s.source).join("، ")) : "",
    d.risk_score < 75 ? shot : "");
  $("result").scrollIntoView({ behavior: "smooth" });
}

async function scan(url) {
  $("error").textContent = "";
  $("scanBtn").disabled = true;
  $("scanBtn").textContent = "جارٍ التحليل...";
  try {
    const d = await api("/api/analyze", { body: { url } });
    render(d);
    save([{ domain: d.domain, score: d.risk_score, label: d.risk_label, id: d.report_id }, ...load()]);
    renderHistory();
    stats();
  } catch (e) {
    $("error").textContent = e.message;
  } finally {
    $("scanBtn").disabled = false;
    $("scanBtn").textContent = "فحص الآن";
  }
}

async function stats() {
  try {
    const d = await api("/api/stats");
    $("sTotal").textContent = d.total_scans;
    $("sThreats").textContent = d.threats_detected;
  } catch {}
}

let qr;
$("qrBtn").onclick = async () => {
  if (qr) { await qr.stop().catch(() => {}); qr = null; $("reader").hidden = true; return; }
  try {
    if (!window.Html5Qrcode) await new Promise((ok, no) => document.head.append(
      el("script", { src: "https://unpkg.com/html5-qrcode@2.3.8/html5-qrcode.min.js", onload: ok, onerror: no })));
    $("reader").hidden = false;
    qr = new Html5Qrcode("reader");
    await qr.start({ facingMode: "environment" }, { fps: 10, qrbox: 220 }, text => {
      $("url").value = text;
      $("qrBtn").click();
      scan(text);        // scanned, never opened
    });
  } catch {
    qr = null;
    $("reader").hidden = true;
    $("error").textContent = "تعذّر تشغيل الكاميرا";
  }
};
$("scanForm").onsubmit = e => { e.preventDefault(); scan($("url").value.trim()); };
$("clearHistory").onclick = () => { save([]); renderHistory(); };
renderHistory();
stats();
const shared = new URLSearchParams(location.search).get("url");
if (shared) $("url").value = shared;     // fill only: a link never triggers a scan by itself
