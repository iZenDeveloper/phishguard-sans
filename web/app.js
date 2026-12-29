import { YOUNG_DAYS, findLinks, findReport, officialName, parseBlocklist, platformOf, rdapServer, registrationDate, rootDomain, verdict } from "./check.js";
import { fontMarks } from "./marks.js";

const $ = (id) => document.getElementById(id);
const preview = document.documentElement.hasAttribute("data-preview"); // hosted where services and other sites are blocked
const LIST_URL = "https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/urls.txt";
const SAMPLE = "Vietcombank: Tai khoan cua quy khach bi khoa. Xac minh ngay tai vietcombank.vn-cbs.xyz";
const MAX_LINKS = 5;
const ORDER = ["reported", "suspicious", "unknown", "official"];
const TEXT = {
  reported: ["Đã bị báo cáo lừa đảo", "Đừng mở link này. Nếu đã nhập mật khẩu hoặc OTP, hãy gọi ngay cho ngân hàng theo số in trên thẻ."],
  suspicious: ["Đáng ngờ", "Đừng nhập mật khẩu, OTP hay số thẻ. Muốn chắc, hãy tự mở ứng dụng hoặc trang chính thức thay vì bấm link."],
  unknown: ["Chưa có dữ liệu", "Chưa ai báo cáo không có nghĩa là an toàn. Đừng nhập mật khẩu hay OTP nếu link đến từ người lạ."],
  official: ["Tên miền chính thức", "Link dẫn đến đúng nơi này. Dù vậy, đừng đọc mã OTP cho bất kỳ ai."],
};

const lists = await (await fetch("lists.json")).json();
const servers = await (await fetch("rdap.json")).json();
const suffixes = new Set(lists.suffixes);
const ages = new Map();
let block = { hosts: new Set(), pages: [], ready: false };
let run = 0;

// --- blocklist: the whole list comes to the phone, so no address is ever sent out to be looked up ---

function useList(text, saved) {
  const { hosts, pages } = parseBlocklist(text, lists);
  if (hosts.length < 1000) throw new Error("list too short");
  block = { hosts: new Set(hosts), pages, ready: true };
  $("status").textContent = `Đang đối chiếu với ${hosts.length.toLocaleString("vi-VN")} trang bị báo cáo, cập nhật ${new Date(saved).toLocaleDateString("vi-VN")}.`;
  check();
}

async function loadList() {
  let cache, saved = 0;
  try {
    cache = await caches.open("blocklist");
    const old = await cache.match(LIST_URL);
    if (old) {
      saved = Number(old.headers.get("x-saved"));
      useList(await old.text(), saved);
    }
  } catch { /* no cache here: download every time */ }
  if (Date.now() - saved < 864e5) return;
  try {
    const r = await fetch(preview ? "urls.csv" : LIST_URL);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const text = await r.text(), now = Date.now();
    useList(text, now);
    await cache?.put(LIST_URL, new Response(text, { headers: { "x-saved": String(now) } })).catch(() => {});
  } catch {
    if (!saved) {
      $("status").textContent = "Chưa tải được danh sách trang bị báo cáo. Kiểm tra mạng rồi mở lại trang.";
      check();
    }
  }
}

// --- domain age ---

function domainAge(domain) {
  if (!ages.has(domain)) ages.set(domain, (async () => {
    const server = rdapServer(servers, domain);
    if (!server || preview) return null;
    const r = await fetch(`${server}domain/${domain}`, { signal: AbortSignal.timeout(8000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return registrationDate(await r.json());
  })().catch(() => { ages.delete(domain); return null; }));
  return ages.get(domain);
}

// --- one result per link ---

async function examine(url) {
  const root = rootDomain(url.hostname, suffixes);
  const hosting = lists.hosting.find((x) => url.hostname.endsWith("." + x));
  const shortener = lists.shorteners.includes(root);
  const platform = platformOf(url.hostname, lists);
  const facts = { report: findReport(url, block), official: platform ? null : officialName(url.hostname, lists), marked: await fontMarks(url) };
  const reasons = [];
  if (facts.report) reasons.push("Có trong danh sách trang bị báo cáo của Chống Lừa Đảo.");
  else if (!block.ready) reasons.push("Chưa đối chiếu được với danh sách trang bị báo cáo.");
  if (platform) reasons.push(`Ai cũng đăng được nội dung trên ${platform}, nên hãy xem kỹ người gửi.`);
  if (facts.official) reasons.push(`Thuộc về ${facts.official}.`);
  if (shortener) reasons.push("Đây là link rút gọn, che mất địa chỉ thật.");
  else if (facts.marked && !facts.official) reasons.push("Tên miền có dấu hiệu bất thường, xem phần tô màu.");
  if (hosting) reasons.push(`Nằm trên ${hosting}, nơi ai cũng tạo trang được miễn phí.`);
  return { url, root, facts, reasons, askAge: !facts.official && !platform && !hosting && !shortener && /[a-z]/i.test(root) };
}

function el(tag, props = {}, ...children) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...children);
  return e;
}

function slab({ url, root, facts, reasons }) {
  const v = verdict(facts), [title, advice] = TEXT[v];
  const box = el("div", { className: "in" },
    el("h2", { textContent: title }),
    el("p", { className: "real" }, "Tên miền thật", el("b", { textContent: root })),
    el("p", { className: "link", textContent: url.href, tabIndex: 0 }),
    el("ul", {}, ...reasons.map((t) => el("li", { textContent: t }))),
    el("p", { className: "do", textContent: advice }));
  if ((v === "reported" || v === "suspicious") && navigator.share && !preview) {
    const b = el("button", { type: "button", textContent: "Cảnh báo người thân" });
    b.addEventListener("click", () => navigator.share({
      text: `${v === "reported" ? "Link này đã bị báo cáo lừa đảo" : "Link này đáng ngờ"}, đừng bấm vào: ${root.replaceAll(".", "[.]")}`,
    }).catch(() => {}));
    box.append(el("div", { className: "row" }, b));
  }
  const s = el("section", { className: "slab" }, box);
  s.dataset.v = v;
  return s;
}

function message(title, text) {
  return el("section", { className: "slab" }, el("div", { className: "in" }, el("h2", { textContent: title }), el("p", { textContent: text })));
}

async function check() {
  const mine = ++run;
  const text = $("message").value;
  const links = findLinks(text).slice(0, MAX_LINKS);
  if (!text.trim()) return $("results").replaceChildren();
  if (!links.length) return $("results").replaceChildren(message("Không thấy link nào",
    "Tin nhắn không có link vẫn có thể là lừa đảo. Đừng chuyển tiền, đọc OTP hay gọi lại số lạ khi bị giục."));
  const found = await Promise.all(links.map(examine));
  const draw = () => {
    if (mine !== run) return;
    found.sort((a, b) => ORDER.indexOf(verdict(a.facts)) - ORDER.indexOf(verdict(b.facts)));
    $("results").replaceChildren(...found.map(slab));
  };
  draw();
  await Promise.all(found.filter((x) => x.askAge).map(async (x) => {
    const date = await domainAge(x.root);
    if (!date) return;
    x.facts.ageDays = Math.floor((Date.now() - date) / 864e5);
    const day = date.toLocaleDateString("vi-VN");
    x.reasons.push(x.facts.ageDays < YOUNG_DAYS ? `Tên miền mới đăng ký ${x.facts.ageDays} ngày trước (${day}).` : `Tên miền đăng ký từ ${day}.`);
  }));
  draw();
}

// --- controls ---

let timer;
$("message").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(check, 250); });
$("clear").addEventListener("click", () => { $("message").value = ""; check(); $("message").focus(); });
$("paste").hidden = preview || !navigator.clipboard?.readText;
$("paste").addEventListener("click", async () => {
  try {
    $("message").value = await navigator.clipboard.readText();
    check();
    $("results").scrollIntoView({ block: "nearest" });
  } catch { $("message").focus(); } // permission refused: the person can still paste by hand
});
$("faster").hidden = preview || matchMedia("(display-mode: standalone)").matches;
addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  $("install").hidden = false;
  $("install").onclick = () => { e.prompt(); $("install").hidden = true; };
});

async function sharedText() {
  if (!new URLSearchParams(location.search).has("shared")) return null;
  history.replaceState(null, "", "./");
  const cache = await caches.open("shared"), r = await cache.match("text");
  await cache.delete("text"); // read once, keep nothing
  return r ? r.text() : null;
}

const shared = await sharedText().catch(() => null);
$("message").value ||= shared ?? SAMPLE;
if (!shared && $("message").value === SAMPLE) {
  document.querySelector("label").textContent = "Dán cả tin nhắn vào đây (đang hiện tin nhắn mẫu)";
  $("message").addEventListener("focus", function first() {
    if (this.value === SAMPLE) this.select();
    document.querySelector("label").textContent = "Dán cả tin nhắn vào đây";
    this.removeEventListener("focus", first);
  });
}
check();
loadList();
if (!preview) navigator.serviceWorker?.register("sw.js").catch(() => {});
