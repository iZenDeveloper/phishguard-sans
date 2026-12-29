import { findReport } from "./check.js";
import { getBlocklist, updateBlocklist } from "./data.js";

const DAY = 24 * 60;

async function refresh() {
  try {
    await updateBlocklist();
  } catch (e) {
    console.warn("PhishGuard: chưa cập nhật được danh sách:", e.message);
    chrome.alarms.create("retry", { delayInMinutes: 30 });
  }
}

function schedule() {
  chrome.alarms.create("daily", { periodInMinutes: DAY });
}

chrome.runtime.onInstalled.addListener(() => { schedule(); refresh(); });
chrome.runtime.onStartup.addListener(async () => {
  schedule();
  const { updated } = await getBlocklist();
  if (!updated || Date.now() - updated > DAY * 60_000) refresh();
});
chrome.alarms.onAlarm.addListener(refresh);

chrome.webNavigation.onBeforeNavigate.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0) return;
  const u = new URL(url);
  const report = findReport(u, await getBlocklist());
  if (!report) return;
  const { allowed = [] } = await chrome.storage.session.get("allowed");
  if (allowed.includes(u.host)) return;
  chrome.tabs.update(tabId, { url: chrome.runtime.getURL("warning.html") + "#" + encodeURIComponent(url) });
}, { url: [{ schemes: ["http", "https"] }] });
