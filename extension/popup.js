const $ = id => document.getElementById(id);
const DEFAULTS = { api: "https://secu-code-pro.vercel.app", protect: true, trusted: [], checked: 0, blocked: 0 };
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
let s = await chrome.storage.local.get(DEFAULTS), verdict;

function render(v) {
  verdict = v;
  const skip = !v || v.skip;
  $("host").textContent = skip ? "" : v.host;
  $("score").textContent = skip ? "-" : v.score;
  $("score").className = "score " + (skip ? "" : v.level);
  $("label").textContent = skip ? "صفحة داخلية - لا تحتاج فحصاً" : v.label;
  $("reasons").replaceChildren(...(v?.reasons || []).slice(0, 6).map(r => Object.assign(document.createElement("li"), { textContent: r })));
  $("note").textContent = v?.offline ? "الخادم غير متاح: فحص محلي فقط." : v?.confidence === "low" ? "مصادر السمعة غير متاحة: النتيجة محدودة." : "";
  $("trust").textContent = v?.trusted === "user" ? "إلغاء الثقة" : "أثق بهذا الموقع";
  $("deep").disabled = $("trust").disabled = $("report").disabled = skip;
}

async function run(deep) {
  $("label").textContent = "جارٍ الفحص...";
  $("deep").disabled = true;
  render(await chrome.runtime.sendMessage({ type: "check", url: tab.url, deep }));
}

$("protect").checked = s.protect;
$("checked").textContent = s.checked;
$("blocked").textContent = s.blocked;
$("protect").onchange = e => chrome.storage.local.set({ protect: e.target.checked });
$("deep").onclick = () => run(true);
$("opts").onclick = () => chrome.runtime.openOptionsPage();
$("report").onclick = () => chrome.tabs.create({ url: s.api + "/report-url?url=" + encodeURIComponent(verdict.url.split("?")[0]) });
$("trust").onclick = async () => {
  const set = new Set((await chrome.storage.local.get(DEFAULTS)).trusted);
  set.has(verdict.host) ? set.delete(verdict.host) : set.add(verdict.host);
  await chrome.storage.local.set({ trusted: [...set] });
  run(false);
};
run(false);
