// node tests/test_extension.mjs [blocklist.txt]
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as c from "../extension/check.js";

const lists = JSON.parse(readFileSync(new URL("../extension/lists.json", import.meta.url)));
const suffixes = new Set(lists.suffixes);
const U = (s) => new URL(s);

for (const [host, root] of [
  ["a.b.evil.com", "evil.com"], ["shop.evil.com.vn", "evil.com.vn"], ["evil.vn", "evil.vn"], ["com.vn", "com.vn"],
  ["x.y.pages.dev", "y.pages.dev"], ["a.b.up.railway.app", "b.up.railway.app"], ["1.2.3.4", "1.2.3.4"],
]) assert.equal(c.rootDomain(host, suffixes), root, host);

const raw = c.parseBlocklist(
  "evil.com\nsn99.cc:100\ncốccốc.vn\napps.apple.com/app/id1\nvercel.app\nvietcombank.com.vn\nx.gov.vn\n109\n# note\n\nbad.pages.dev\n1.2.3.4\n", lists);
assert.deepEqual(raw.hosts, ["evil.com", "sn99.cc:100", new URL("http://cốccốc.vn").hostname, "bad.pages.dev", "1.2.3.4"]);
const block = { hosts: new Set(raw.hosts), pages: raw.pages };
for (const [url, hit] of [
  ["https://evil.com/a", "evil.com"], ["https://login.evil.com", "evil.com"], ["https://notevil.com", null],
  ["https://evil.com.vn", null], ["https://sn99.cc:100/", "sn99.cc:100"], ["https://sn99.cc/", null],
  ["https://cốccốc.vn", new URL("http://cốccốc.vn").hostname], ["https://apps.apple.com/", null],
  ["https://apps.apple.com/app/id1?l=vi", null], ["https://apps.apple.com/app/id1", "apps.apple.com/app/id1"],
  ["https://apps.apple.com/app/id12", null], ["https://bad.pages.dev", "bad.pages.dev"], ["https://good.pages.dev", null],
  ["http://1.2.3.4/x", "1.2.3.4"], ["https://evil.com./", "evil.com"], ["https://evil.com@good.com/", null],
]) assert.equal(c.findReport(U(url), block), hit, url);

assert.equal(c.officialName("portal.vietcombank.com.vn", lists), "Vietcombank");
assert.equal(c.officialName("dichvucong.gov.vn", lists) !== null, true);
assert.equal(c.officialName("abc.gov.vn", lists), "Cơ quan nhà nước");
assert.equal(c.officialName("vietcombank.com.vn.evil.top", lists), null);

assert.equal(c.platformOf("m.facebook.com", lists), "facebook.com");
assert.equal(c.platformOf("notfacebook.com", lists), null);
assert.equal(c.platformOf("sites.google.com", lists), "sites.google.com");
assert.equal(c.platformOf("google.com", lists), null);

for (const [text, href] of [
  ["Vietcombank: xac minh tai vietcombank.vn-cbs.xyz.", "https://vietcombank.vn-cbs.xyz/"],
  ["Mo https://a.top/x?y=1, truoc 24h", "https://a.top/x?y=1"], ["bcavneid.com/dinh-danh", "https://bcavneid.com/dinh-danh"],
  ["không có gì", null], ["", null], ["javascript:alert(1)", null], ["số dư 1.500.000đ", null],
]) assert.equal(c.findLink(text)?.href ?? null, href, text);
assert.deepEqual(c.findLinks("Vao a.top hoac https://b.vip/x, mail c@d.com, a.top").map((u) => u.href), ["https://a.top/", "https://b.vip/x"]);
assert.equal(c.parseLink("chrome://settings"), null);

assert.equal(c.registrationDate({ events: [{ eventAction: "expiration", eventDate: "2030-01-01" }, { eventAction: "registration", eventDate: "2026-12-01T00:00:00Z" }] }).getUTCFullYear(), 2026);
assert.equal(c.registrationDate({}), null);
const boot = { services: [[["kg"], ["http://rdap.cctld.kg/"]], [["com", "net"], ["https://rdap.verisign.com/com/v1/"]]] };
assert.equal(c.rdapServer(boot, "a.com"), "https://rdap.verisign.com/com/v1/");
assert.equal(c.rdapServer(boot, "a.vn"), null);
assert.equal(c.rdapServer(boot, "a.kg"), null);

assert.equal(c.verdict({ report: "x", official: "y" }), "reported");
assert.equal(c.verdict({ ageDays: 5 }), "suspicious");
assert.equal(c.verdict({ marked: true, ageDays: 5000 }), "suspicious");
assert.equal(c.verdict({ marked: true, official: "y" }), "official");
assert.equal(c.verdict({ ageDays: 5000 }), "unknown");

if (process.argv[2]) {
  const real = c.parseBlocklist(readFileSync(process.argv[2], "utf8"), lists);
  console.log(`real list: ${real.hosts.length} hosts, ${real.pages.length} pages`);
  assert.ok(real.hosts.length > 30000 && real.pages.length < 500);
}
console.log("ALL EXTENSION TESTS PASSED!");
