(async () => {
  try {
    const d = await api("/api/threats/public");
    $("cards").replaceChildren(...[["إجمالي الفحوصات", d.total_scans], ["تهديدات", d.threats_detected],
      ["حرجة", d.critical_count], ["نطاقات في القوائم الحية", d.feeds?.domains || 0]]
      .map(([label, n]) => el("div", { class: "card stat" }, el("b", {}, String(n ?? 0)), el("span", { class: "muted" }, label))));
    $("feedInfo").textContent = d.feeds?.domains ? "مصادر حية: OpenPhish · URLhaus · Phishing Army" : "القوائم الحية لم تُحمّل بعد";
    const list = d.recent_threats || [];
    $("list").replaceChildren(...(list.length ? list.map(t => el("tr", { class: tone(t.risk_score) },
      el("td", { class: "ltr" }, t.domain || "-"), el("td", { class: "tone" }, `${t.risk_score} · ${t.risk_label}`)))
      : [el("tr", {}, el("td", { class: "muted" }, "لا تهديدات مسجّلة بعد"))]));
  } catch (e) {
    $("feedInfo").textContent = e.message;
  }
})();
