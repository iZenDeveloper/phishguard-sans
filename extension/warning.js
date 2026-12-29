import { parseLink } from "./check.js";

const url = parseLink(decodeURIComponent(location.hash.slice(1)));
const go = document.getElementById("go");
document.getElementById("link").textContent = url ? url.href : "";
go.hidden = !url;

document.getElementById("back").addEventListener("click", async () => {
  const tab = await chrome.tabs.getCurrent();
  chrome.tabs.update(tab.id, { url: "chrome://newtab/" });
});
go.addEventListener("click", async () => {
  const { allowed = [] } = await chrome.storage.session.get("allowed");
  await chrome.storage.session.set({ allowed: [...new Set([...allowed, url.host])] }); // until the browser closes
  location.replace(url.href);
});
