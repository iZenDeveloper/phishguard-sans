// Loading and caching of the lists. The blocklist is downloaded whole, so no visited address leaves the browser.
import { parseBlocklist } from "./check.js";

export const LIST_URL =
  "https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/urls.txt";
const MIN_ENTRIES = 1000;

let lists, block;

export async function getLists() {
  lists ??= await (await fetch(chrome.runtime.getURL("lists.json"))).json();
  return lists;
}

export async function getBlocklist() {
  if (!block) {
    const { blocklist } = await chrome.storage.local.get("blocklist");
    if (!blocklist) return { hosts: new Set(), pages: [], updated: null };
    block = { hosts: new Set(blocklist.hosts), pages: blocklist.pages, updated: blocklist.updated };
  }
  return block;
}

/** Download a fresh copy. A failed or truncated download keeps the old one. */
export async function updateBlocklist() {
  const r = await fetch(LIST_URL, { cache: "no-cache" });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const fresh = parseBlocklist(await r.text(), await getLists());
  const old = (await getBlocklist()).hosts.size;
  if (fresh.hosts.length < MIN_ENTRIES || fresh.hosts.length < old / 2) throw new Error("danh sách tải về quá ngắn");
  await chrome.storage.local.set({ blocklist: { ...fresh, updated: Date.now() } });
  block = null;
  return getBlocklist();
}

chrome.storage.onChanged.addListener((changes) => { if (changes.blocklist) block = null; });
