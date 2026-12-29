$("bulkForm").onsubmit = async e => {
  e.preventDefault();
  $("error").textContent = "";
  $("btn").disabled = true;
  $("btn").textContent = "جارٍ الفحص...";
  try {
    const d = await api("/api/bulk", { body: { urls: $("urls").value.split("\n") } });
    $("results").replaceChildren(
      el("p", { class: "muted" }, `خطير: ${d.summary.critical} · مشبوه: ${d.summary.suspicious} · بلا تهديدات: ${d.summary.safe}`),
      ...d.results.map(r => el("div", { class: `card verdict ${r.success ? tone(r.risk_score) : ""} row between` },
        el("span", { class: "ltr grow" }, r.domain || r.error),
        r.success ? el("strong", { class: "tone" }, `${r.risk_score} · ${r.risk_label}`) : null,
        r.report_id ? el("a", { href: "/r/" + r.report_id }, "التقرير") : null)));
  } catch (err) {
    $("error").textContent = err.message;
  } finally {
    $("btn").disabled = false;
    $("btn").textContent = "بدء الفحص";
  }
};
