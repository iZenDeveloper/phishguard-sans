// Pure logic, shared by the service worker, the popup and the tests.

/** Parse what a person typed or pasted. Returns a URL for http(s) links, otherwise null. */
export function parseLink(text) {
  let s = text.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "https://" + s;
  try {
    const u = new URL(s);
    return /^https?:$/.test(u.protocol) && (u.hostname.includes(".") || u.hostname.startsWith("[")) ? u : null;
  } catch {
    return null;
  }
}

/** First link in a text message, with or without https://. */
export function findLink(text) {
  const m = text.match(/https?:\/\/[^\s<>"]+/i) || text.match(/(?:[\p{L}\p{N}_-]+\.)+\p{L}{2,}(?::\d+)?(?:[/?#][^\s<>"]*)?/u);
  return m ? parseLink(m[0].replace(/[.,;:!?)\]}'”’]+$/, "")) : null;
}

const isIp = (host) => host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host);

/** The part of a host that someone had to register: shop.evil.com.vn -> evil.com.vn */
export function rootDomain(host, suffixes) {
  if (isIp(host)) return host;
  const labels = host.replace(/\.$/, "").split(".");
  let keep = 2;
  for (let n = 2; n < labels.length; n++) if (suffixes.has(labels.slice(-n).join("."))) keep = n + 1;
  return labels.slice(-keep).join(".");
}

/** Turn the downloaded text into { hosts, pages }. Entries that would block a whole platform are dropped. */
export function parseBlocklist(text, lists) {
  const hosts = [], pages = [];
  const suffixes = new Set(lists.suffixes);
  for (const line of text.split("\n")) {
    const s = line.trim();
    if (!/^(https?:\/\/)?[^/#]+\.[^/#]+/i.test(s)) continue;
    let u;
    try { u = new URL("http://" + s.replace(/^https?:\/\//i, "")); } catch { continue; }
    if (u.pathname !== "/" || u.search) pages.push(u.host + u.pathname + u.search);
    else if (!suffixes.has(u.hostname) && !officialName(u.hostname, lists)) hosts.push(u.host);
  }
  return { hosts, pages };
}

/** Name of the organization if the host is under one of its listed domains. */
export function officialName(host, lists) {
  const labels = host.replace(/\.$/, "").split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const d = labels.slice(i).join(".");
    if (Object.hasOwn(lists.official, d)) return lists.official[d];
    if (i > 0 && lists.officialSuffixes.includes(d)) return "Cơ quan nhà nước";
  }
  return null;
}

/** The blocklist entry that covers this URL, or null. A listed domain also covers its subdomains. */
export function findReport(url, block) {
  const host = url.hostname.replace(/\.$/, "");
  if (url.port && block.hosts.has(`${host}:${url.port}`)) return `${host}:${url.port}`;
  if (isIp(host)) return block.hosts.has(host) ? host : null;
  const labels = host.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const d = labels.slice(i).join(".");
    if (block.hosts.has(d)) return d;
  }
  const page = url.host + url.pathname + url.search;
  return block.pages.find((p) => page === p || page.startsWith(p.replace(/\/$/, "") + "/")) ?? null;
}

/** Registration date in an RDAP answer (RFC 9083), or null. */
export function registrationDate(rdap) {
  const e = rdap?.events?.find((x) => x.eventAction === "registration");
  const d = e ? new Date(e.eventDate) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
}

/** RDAP server for a domain from IANA's bootstrap file (RFC 9224), or null. */
export function rdapServer(bootstrap, domain) {
  const tld = domain.split(".").pop();
  const entry = bootstrap.services.find(([tlds]) => tlds.includes(tld));
  const base = entry?.[1].find((x) => x.startsWith("https://"));
  return base ? base.replace(/\/?$/, "/") : null;
}

export const YOUNG_DAYS = 90;

/** "reported" | "suspicious" | "official" | "unknown". There is deliberately no "safe". */
export function verdict({ report, official, ageDays, marked }) {
  if (report) return "reported";
  if (official) return "official";
  if (marked || (ageDays != null && ageDays < YOUNG_DAYS)) return "suspicious";
  return "unknown";
}
