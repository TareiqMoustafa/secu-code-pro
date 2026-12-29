// تنبيه داخل الصفحة - المطورون: طارق مصطفى · مازن عمرو
(() => {
  let shown = false;
  function banner(title, reasons) {
    if (shown) return;
    shown = true;
    const host = document.createElement("div");
    const root = host.attachShadow({ mode: "closed" });
    const box = document.createElement("div");
    box.dir = "rtl";
    box.style.cssText = "position:fixed;z-index:2147483647;top:12px;right:12px;max-width:360px;padding:14px 16px;border-radius:14px;background:#1c1304;color:#fde68a;border:1px solid #d97706;box-shadow:0 12px 40px #0008;font:14px/1.7 'Segoe UI',Tahoma,sans-serif";
    const h = document.createElement("strong");
    h.textContent = "تنبيه SecuCode: " + title;
    const p = document.createElement("div");
    p.textContent = reasons.slice(0, 3).join(" · ");
    const x = document.createElement("button");
    x.textContent = "حسناً، فهمت";
    x.style.cssText = "margin-top:8px;background:#d97706;color:#000;border:0;border-radius:8px;padding:5px 12px;font:600 13px inherit;cursor:pointer";
    x.onclick = () => host.remove();
    box.append(h, p, x);
    root.append(box);
    document.documentElement.append(host);
  }
  const show = v => v?.level === "suspicious" && banner("هذا الموقع مشبوه", v.reasons);

  chrome.runtime.onMessage.addListener(m => { if (m.type === "banner") show(m.verdict); });
  chrome.runtime.sendMessage({ type: "pageVerdict" }, r => {
    if (chrome.runtime.lastError || !r?.protect) return;
    const localHost = /^(localhost|127\.|10\.|192\.168\.)/.test(location.hostname);
    if (location.protocol === "http:" && !localHost && document.querySelector("input[type=password]"))
      banner("لا تكتب كلمة المرور هنا", ["الصفحة غير مشفّرة ويمكن التنصّت على ما تكتبه"]);
    else show(r.verdict);
  });
})();
