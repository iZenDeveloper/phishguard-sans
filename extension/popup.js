import { YOUNG_DAYS, findLink, findReport, officialName, parseLink, platformOf, rdapServer, registrationDate, rootDomain, verdict } from "./check.js";
import { fontMarks } from "./marks.js";
import { getBlocklist, getLists, updateBlocklist } from "./data.js";

const $ = (id) => document.getElementById(id);
const TITLES = {
  reported: "Đã bị báo cáo lừa đảo",
  suspicious: "Đáng ngờ, hãy kiểm tra kỹ",
  official: "Có trong danh sách tên miền chính thức",
  unknown: "Chưa có dữ liệu về trang này",
};
let run = 0;

async function domainAge(domain) {
  const { bootstrap } = await chrome.storage.local.get("bootstrap");
  let data = bootstrap;
  if (!data || Date.now() - data.saved > 30 * 864e5) {
    const r = await fetch("https://data.iana.org/rdap/dns.json");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    data = { saved: Date.now(), services: (await r.json()).services };
    await chrome.storage.local.set({ bootstrap: data });
  }
  const server = rdapServer(data, domain);
  if (!server) return { supported: false };
  const r = await fetch(`${server}domain/${domain}`, { signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return { supported: true, date: registrationDate(await r.json()) };
}

function show(url, facts, reasons) {
  const v = verdict(facts);
  $("result").dataset.verdict = v;
  $("link").textContent = url.href;
  $("title").textContent = TITLES[v];
  $("reasons").replaceChildren(...reasons.map((t) => Object.assign(document.createElement("li"), { textContent: t })));
}

async function check(url) {
  const mine = ++run;
  const lists = await getLists();
  const block = await getBlocklist();
  const root = rootDomain(url.hostname, new Set(lists.suffixes));
  const hosting = lists.hosting.find((x) => url.hostname.endsWith("." + x));
  const platform = platformOf(url.hostname, lists);
  const facts = {
    report: findReport(url, block),
    official: platform ? null : officialName(url.hostname, lists),
    marked: await fontMarks(url),
  };
  const shortener = lists.shorteners.includes(root);
  if (mine !== run) return;
  const reasons = [];
  $("root").textContent = root;
  if (facts.report) reasons.push(`"${facts.report}" có trong danh sách của Chống Lừa Đảo.`);
  else if (!block.updated) reasons.push("Chưa tải được danh sách lừa đảo, nên chưa đối chiếu được.");
  if (platform) reasons.push(`Ai cũng đăng được nội dung trên ${platform}, nên hãy xem kỹ người gửi.`);
  if (facts.official) reasons.push(`Thuộc về: ${facts.official}.`);
  if (shortener) reasons.push("Link rút gọn che mất địa chỉ thật.");
  else if (facts.marked && !facts.official) reasons.push("Tên miền có dấu hiệu bất thường, xem phần tô màu ở trên.");
  if (hosting) reasons.push(`Nằm trên ${hosting}, nơi ai cũng tạo trang được miễn phí.`);
  show(url, facts, reasons);
  if (facts.report || facts.official || platform || shortener || hosting || !/[a-z]/i.test(root)) return;

  const waiting = [...reasons, "Đang tra ngày đăng ký tên miền…"];
  show(url, facts, waiting);
  let line;
  try {
    const { supported, date } = await domainAge(root);
    if (!supported) line = `Đuôi .${root.split(".").pop()} không công khai ngày đăng ký.`;
    else if (!date) line = "Không có ngày đăng ký.";
    else {
      facts.ageDays = Math.floor((Date.now() - date) / 864e5);
      const day = date.toLocaleDateString("vi-VN");
      line = facts.ageDays < YOUNG_DAYS
        ? `Tên miền mới đăng ký ${facts.ageDays} ngày trước (${day}).`
        : `Tên miền đăng ký từ ${day}.`;
    }
  } catch {
    line = "Không tra được ngày đăng ký tên miền.";
  }
  if (mine === run) show(url, facts, [...reasons, line]);
}

async function status() {
  const { hosts, updated } = await getBlocklist();
  $("status").textContent = updated
    ? `${hosts.size.toLocaleString("vi-VN")} trang, cập nhật ${new Date(updated).toLocaleDateString("vi-VN")}`
    : "Chưa có danh sách lừa đảo";
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  const url = findLink($("text").value);
  if (url) return check(url);
  run++;
  delete $("result").dataset.verdict;
  $("link").textContent = "";
  $("title").textContent = "Không tìm thấy link nào trong đoạn này";
  $("reasons").replaceChildren();
});
$("update").addEventListener("click", async () => {
  $("status").textContent = "Đang tải…";
  try { await updateBlocklist(); await status(); } catch (e) { $("status").textContent = `Chưa tải được: ${e.message}`; }
});

status();
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
const current = tab?.url && /^https?:/.test(tab.url) ? parseLink(tab.url) : null;
if (current) check(current);
else $("title").textContent = "Dán link vào ô bên dưới để kiểm tra";
