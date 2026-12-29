const $ = id => document.getElementById(id);
const s = await chrome.storage.local.get({ api: "https://secu-code-pro.vercel.app", protect: true, cloud: true, trusted: [] });
$("protect").checked = s.protect;
$("cloud").checked = s.cloud;
$("api").value = s.api;
$("trusted").value = s.trusted.join("\n");

$("save").onclick = async () => {
  const api = $("api").value.trim().replace(/\/+$/, "");
  if (!/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1))/.test(api)) return ($("msg").textContent = "العنوان يجب أن يبدأ بـ https://");
  await chrome.storage.local.set({
    api, protect: $("protect").checked, cloud: $("cloud").checked,
    trusted: $("trusted").value.split(/\s+/).map(x => x.toLowerCase().replace(/^www\./, "")).filter(Boolean),
  });
  $("msg").textContent = "تم الحفظ";
};
