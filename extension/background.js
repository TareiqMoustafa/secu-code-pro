// درع التصفح - المطورون: طارق مصطفى · مازن عمرو
import * as E from "./engine.js";

const DEFAULTS = { api: "https://secu-code-pro.vercel.app", protect: true, cloud: true, trusted: [], checked: 0, blocked: 0 };
const TTL = 30 * 60 * 1000;
const rules = fetch(chrome.runtime.getURL("rules.json")).then(r => r.json());
const settings = () => chrome.storage.local.get(DEFAULTS);
const session = async (key, fallback) => (await chrome.storage.session.get({ [key]: fallback }))[key];

async function bump(key) {
  const s = await settings();
  await chrome.storage.local.set({ [key]: s[key] + 1 });
}

const inflight = new Map();   // طلب واحد لكل رابط
function cloudCheck(api, url, mode) {
  const id = mode + url;
  if (!inflight.has(id)) inflight.set(id, cloudFetch(api, url, mode).finally(() => inflight.delete(id)));
  return inflight.get(id);
}

async function cloudFetch(api, url, mode) {
  const key = "c:" + mode + url, hit = await session(key, null);
  if (hit && Date.now() - hit.at < TTL) return hit.data;
  const res = await fetch(api + "/api/analyze", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, mode }), signal: AbortSignal.timeout(15000),
  });
  const d = await res.json();
  if (!d.success) throw new Error(d.error || "server");
  const data = { score: d.risk_score, reasons: d.reasons || [], confidence: d.confidence, report: d.report_id || null };
  await chrome.storage.session.set({ [key]: { at: Date.now(), data } });
  return data;
}

// deep = طلب صريح من المستخدم (يرسل الرابط كاملاً)
async function check(raw, { deep = false, localOnly = false } = {}) {
  const R = await rules, s = await settings(), t = E.parseUrl(raw);
  if (!t || E.isLocal(t.host)) return { skip: true };
  const host = t.host.replace(/^www\./, "");
  const base = { host, url: t.url, score: 0, reasons: [], source: "local" };
  if (s.trusted.includes(host) && !deep) return { ...base, trusted: "user", level: "safe", label: "موثوق من قِبلك" };
  if (E.isTrusted(R, t) && !deep) return { ...base, level: "safe", label: "موقع موثوق" };

  const signals = E.inspect(R, t);
  Object.assign(base, { score: E.combine(signals.map(x => x[1])), reasons: signals.map(x => x[2]) });
  if ((s.cloud || deep) && !localOnly) {
    // الخصوصية: التلقائي يرسل الموقع فقط، والمسار فقط للمنصات المشتركة، بلا أي query
    const sent = deep ? t.url : t.origin + (E.isUserContent(R, t.host) ? t.path : "/");
    try {
      const c = await cloudCheck(s.api, sent, deep ? "manual" : "auto");
      Object.assign(base, { score: Math.max(base.score, c.score), confidence: c.confidence, report: c.report,
                            reasons: [...new Set([...base.reasons, ...c.reasons])], source: "cloud" });
    } catch { base.offline = true; }
  }
  const [level, label] = E.level(base.score);
  return { ...base, level, label };
}

function badge(tabId, v) {
  const [text, color] = v.skip ? ["", "#64748b"] : v.level === "critical" ? ["✕", "#dc2626"]
    : v.level === "suspicious" ? ["!", "#d97706"] : ["✓", "#059669"];
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

async function apply(tabId, url, v) {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const current = tab && E.parseUrl(tab.pendingUrl || tab.url);
  if (!current || current.url !== E.parseUrl(url)?.url) return;   // غادر المستخدم الصفحة
  await chrome.storage.session.set({ ["tab:" + tabId]: v });
  badge(tabId, v);
  if (v.skip) return;
  const s = await settings();
  const allowed = await session("allow", []);
  if (s.protect && v.level === "critical" && !allowed.includes(v.host)) {
    await bump("blocked");
    await chrome.storage.session.set({ ["warn:" + tabId]: { ...v, target: url } });
    await chrome.tabs.update(tabId, { url: chrome.runtime.getURL("warning.html?tab=" + tabId) });
  } else if (s.protect && v.level === "suspicious") {
    chrome.tabs.sendMessage(tabId, { type: "banner", verdict: v }).catch(() => {});
  }
}

async function onNavigate({ tabId, frameId, url }) {
  if (frameId !== 0 || !/^https?:/.test(url) || !(await settings()).protect) return;
  const local = await check(url, { localOnly: true });
  if (local.skip || local.level === "critical") return apply(tabId, url, local);   // حجب فوري بلا انتظار
  await apply(tabId, url, await check(url));
}

chrome.webNavigation.onBeforeNavigate.addListener(onNavigate);
chrome.webNavigation.onCommitted.addListener(d => { onNavigate(d); if (d.frameId === 0) bump("checked"); });
chrome.webNavigation.onCompleted.addListener(async ({ tabId, frameId }) => {
  const v = frameId === 0 && await session("tab:" + tabId, null);
  if (v) badge(tabId, v);
});
chrome.tabs.onRemoved.addListener(id => chrome.storage.session.remove(["tab:" + id, "warn:" + id]));

chrome.runtime.onInstalled.addListener(({ reason }) => {
  chrome.contextMenus.create({ id: "scan-link", title: "افحص هذا الرابط قبل فتحه - SecuCode", contexts: ["link"] });
  if (reason === "install") chrome.runtime.openOptionsPage();
});
chrome.contextMenus.onClicked.addListener(async ({ linkUrl }) => {
  const id = "l" + Date.now();
  const tab = await chrome.tabs.create({ url: chrome.runtime.getURL("warning.html?tab=" + id) });
  const v = await check(linkUrl, { deep: true });
  await chrome.storage.session.set({ ["warn:" + id]: { ...v, target: linkUrl, preview: true } });
  chrome.tabs.sendMessage(tab.id, { type: "ready" }).catch(() => {});
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    if (msg.type === "check") return check(msg.url, { deep: msg.deep });
    if (msg.type === "pageVerdict") {
      const s = await settings();
      const v = sender.tab && await session("tab:" + sender.tab.id, null);
      return { protect: s.protect, verdict: v };
    }
    if (msg.type === "proceed" && sender.url?.startsWith(chrome.runtime.getURL(""))) {
      await chrome.storage.session.set({ allow: [...await session("allow", []), msg.host] });
      return true;
    }
  })().then(reply, () => reply(null));
  return true;
});
