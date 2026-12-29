const $ = id => document.getElementById(id);
const key = "warn:" + new URLSearchParams(location.search).get("tab");

async function render() {
  const v = (await chrome.storage.session.get(key))[key];
  if (!v) return;
  $("title").textContent = v.skip ? "تعذّر فحص هذا الرابط" : v.preview ? "نتيجة فحص الرابط: " + v.label : "حجبنا هذا الموقع لحمايتك";
  $("score").textContent = v.skip ? "-" : v.score + " / 100";
  $("score").className = "score " + (v.level || "");
  $("target").textContent = v.target;
  $("reasons").replaceChildren(...(v.reasons || []).map(r => Object.assign(document.createElement("li"), { textContent: r })));
  $("go").hidden = !/^https?:/i.test(v.target);
  $("go").textContent = v.preview && v.level !== "critical" ? "فتح الرابط" : "المتابعة على مسؤوليتي";
  $("go").onclick = async () => {
    if (v.level === "critical") await chrome.runtime.sendMessage({ type: "proceed", host: v.host });
    location.href = v.target;
  };
}

$("back").onclick = async () => {
  const tab = await chrome.tabs.getCurrent();
  chrome.tabs.update(tab.id, { url: "chrome://newtab/" });
};
chrome.storage.onChanged.addListener((c, area) => area === "session" && c[key] && render());
render();
