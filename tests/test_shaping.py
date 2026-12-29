#!/usr/bin/env python3
"""Automated HarfBuzz shaping test suite for PhishGuard Sans."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import uharfbuzz as hb
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parent.parent
FONT_PATH = ROOT / "dist" / "PhishGuardSans.ttf"


def load_shaper(path: Path):
    data = path.read_bytes()
    face = hb.Face(data)
    font = hb.Font(face)
    tt = TTFont(str(path))
    order = tt.getGlyphOrder()
    return font, order


def classify_glyph(gname: str) -> str:
    if gname == "invis_alert":
        return "invis"
    if gname.endswith((".proto_ok",)):
        return "proto_ok"
    if gname.endswith((".proto_http", ".http_end")):
        return "proto_http"
    if gname.endswith(".sub"):
        return "sub"
    if gname.endswith(".root"):
        return "root"
    if gname.endswith((".danger", ".puny_start", ".ip_start", ".homo_start", ".idn_start", ".uinfo_start", ".v6_start", ".pct_start")):
        return "danger"
    if gname.endswith((".brand", ".brand_start", ".gov_start", ".lure_start")):
        return "brand"
    if gname.endswith((".care", ".care_start")):
        return "care"
    if gname.endswith((".short", ".short_start")):
        return "short"
    if gname.endswith(".path"):
        return "path"
    if "." in gname:
        suf = gname.split(".", 1)[1]
        if suf in ("auth", "uinfo", "tld", "tld_end", "ip1", "ip2", "ip3", "ip4", "num", "hexn", "ux", "off", "osub", "conf_only", "pdot_auth", "pdot_root", "v6") or suf.endswith(("_al", "_ar")):
            return f"LEAKED:{suf}"
    return "prose"


def shape_text(
    font: hb.Font,
    order: list[str],
    text: str,
    features: dict[str, bool] | None = None,
    flags: int = 0,
) -> list[tuple[str, str]]:
    buf = hb.Buffer()
    if flags:
        buf.flags = flags
    buf.add_str(text)
    buf.guess_segment_properties()
    hb.shape(font, buf, features or {"calt": True})
    out = []
    for info in buf.glyph_infos:
        gn = order[info.codepoint]
        out.append((gn, classify_glyph(gn)))
    return out


def shape_buckets(font: hb.Font, order: list[str], text: str, features: dict[str, bool] | None = None) -> list[str]:
    return [b for _, b in shape_text(font, order, text, features)]


def assert_segments(
    font: hb.Font,
    order: list[str],
    text: str,
    segments: list[tuple[str, str]],
    name: str,
    features: dict[str, bool] | None = None,
    flags: int = 0,
) -> None:
    expected: list[str] = []
    for seg_txt, bucket in segments:
        expected.extend([bucket] * len(seg_txt))
    shaped = shape_text(font, order, text, features, flags=flags)
    actual = [b for _, b in shaped]
    if actual != expected:
        details = [(gn, b, e) for (gn, b), e in zip(shaped, expected) if b != e]
        raise AssertionError(
            f"FAIL [{name}] on {text!r}\n"
            f"  len actual={len(actual)} expected={len(expected)}\n"
            f"  actual:   {actual}\n"
            f"  expected: {expected}\n"
            f"  mismatches (first 12): {details[:12]}"
        )
    print(f"  PASS [{name}]")


def main() -> None:
    if not FONT_PATH.exists():
        print(f"Font not found: {FONT_PATH}", file=sys.stderr)
        sys.exit(1)

    font, order = load_shaper(FONT_PATH)
    print(f"Running PhishGuard Sans HarfBuzz tests against {FONT_PATH.name}...")

    # 1. Standard https URL
    assert_segments(
        font, order, "https://mail.google.com/mail/u/0",
        [("https://", "proto_ok"), ("mail.", "sub"), ("google.com", "root"), ("/mail/u/0", "path")],
        "01 standard https",
    )

    # 2. Legitimate multi-part .com.vn
    assert_segments(
        font, order, "https://ebank.portal.vietcombank.com.vn/login",
        [("https://", "proto_ok"), ("ebank.portal.", "sub"), ("vietcombank.com.vn", "root"), ("/login", "path")],
        "02 legitimate .com.vn",
    )

    # 3. Subdomain spoofing with .com.vn decoy
    assert_segments(
        font, order, "https://vcb.com.vn.secure-login.phish.top/otp",
        [("https://", "proto_ok"), ("vcb", "brand"), (".com.vn.secure-login.", "sub"), ("phish.top", "care"), ("/otp", "path")],
        "03 subdomain spoof .com.vn decoy",
    )

    # 4. Multi-part .co.uk spoofing
    assert_segments(
        font, order, "https://paypal.com.account-check.scam.co.uk/verify",
        [("https://", "proto_ok"), ("paypal.com.account-check.", "sub"), ("scam.co.uk", "root"), ("/verify", "path")],
        "04 multi-part .co.uk spoof",
    )

    # 5. Bare domain without trailing slash or subdomain
    assert_segments(
        font, order, "https://github.com",
        [("https://", "proto_ok"), ("github.com", "root")],
        "05 bare domain no slash",
    )

    # 6. Port + query string containing embedded https://
    assert_segments(
        font, order, "https://sub.evil.xyz:8443/api?next=https://google.com",
        [("https://", "proto_ok"), ("sub.", "sub"), ("evil.xyz", "care"), (":8443/api?next=https://google.com", "path")],
        "06 port and embedded query URL",
    )

    # 7. Userinfo @ spoofing
    assert_segments(
        font, order, "https://www.google.com@evil.xyz/signin",
        [("https://", "proto_ok"), ("www.google.com@", "danger"), ("evil.xyz", "care"), ("/signin", "path")],
        "07 userinfo @ spoof",
    )

    # 8. User:pass@ + subdomain + port
    assert_segments(
        font, order, "https://user:pass@bank.com.fake.net:8080/x",
        [("https://", "proto_ok"), ("user:pass@", "danger"), ("bank.com.", "sub"), ("fake.net", "root"), (":8080/x", "path")],
        "08 user:pass@ + sub + port",
    )

    # 9. Punycode root domain
    assert_segments(
        font, order, "https://xn--pple-43d.com/store",
        [("https://", "proto_ok"), ("xn--pple-43d", "danger"), (".com", "root"), ("/store", "path")],
        "09 punycode root label",
    )

    # 10. Punycode with subdomain
    assert_segments(
        font, order, "https://auth.xn--pypal-4ve.com/login",
        [("https://", "proto_ok"), ("auth.", "sub"), ("xn--pypal-4ve", "danger"), (".com", "root"), ("/login", "path")],
        "10 punycode with subdomain",
    )

    # 11. Mixed-script homograph (single-run HarfBuzz)
    assert_segments(
        font, order, "https://p\u0430ypal.com/login",
        [("https://", "proto_ok"), ("p", "root"), ("\u0430", "danger"), ("ypal.com", "root"), ("/login", "path")],
        "11 mixed-script homograph pаypal.com",
    )

    # 11b. Full-Cyrillic confusable label with ASCII TLD (single-run)
    assert_segments(
        font, order, "https://\u0430\u0440\u0440\u04cf\u0435.com/login",
        [("https://", "proto_ok"), ("\u0430\u0440\u0440\u04cf\u0435", "danger"), (".com", "root"), ("/login", "path")],
        "11b Cyrillic label + .com homograph",
    )

    # 12. Isolated Cyrillic confusable runs (simulating Blink script splitting)
    assert_segments(
        font, order, "\u0430",
        [("\u0430", "danger")],
        "12a isolated single Cyrillic confusable",
    )
    assert_segments(
        font, order, "\u0430\u0440\u0440\u04cf\u0435",
        [("\u0430\u0440\u0440\u04cf\u0435", "danger")],
        "12b isolated multi-char Cyrillic confusable",
    )

    # 13. Genuine Russian prose (zero false positives)
    assert_segments(
        font, order, "Привет мир",
        [("Привет мир", "prose")],
        "13 genuine Russian prose",
    )
    assert_segments(
        font, order, "Москва",
        [("Москва", "prose")],
        "13b genuine Russian word Москва",
    )

    # 14. Raw IPv4 + insecure http://
    assert_segments(
        font, order, "http://185.220.101.4/admin",
        [("http://", "proto_http"), ("185.220.101.4", "danger"), ("/admin", "path")],
        "14 raw IPv4 + http://",
    )

    # 15. Localhost 127.0.0.1 whitelisted
    assert_segments(
        font, order, "http://127.0.0.1:3000/test",
        [("http://", "proto_http"), ("127.0.0.1", "root"), (":3000/test", "path")],
        "15 localhost 127.0.0.1 whitelist",
    )

    # 16. Numeric subdomain & 5-octet host NOT false-flagged as IPv4
    assert_segments(
        font, order, "https://123.example.com/a",
        [("https://", "proto_ok"), ("123.", "sub"), ("example.com", "root"), ("/a", "path")],
        "16a numeric subdomain not IPv4",
    )
    assert_segments(
        font, order, "https://1.2.3.4.evil.com/a",
        [("https://", "proto_ok"), ("1.2.3.4.", "sub"), ("evil.com", "root"), ("/a", "path")],
        "16b 4-octet prefix before domain not IPv4",
    )
    assert_segments(
        font, order, "https://127.0.0.10/x",
        [("https://", "proto_ok"), ("127.0.0.10", "danger"), ("/x", "path")],
        "16c 127.0.0.10 NOT whitelisted",
    )
    assert_segments(
        font, order, "https://192.168",
        [("https://", "proto_ok"), ("192.168", "danger")],
        "16d short IPv4 (browsers read it as 192.0.0.168)",
    )

    # 17. Invisible / Trojan Source control chars (with PRESERVE_DEFAULT_IGNORABLES)
    # Note: default-ignorable codepoints are hidden by HarfBuzz unless the host preserves them.
    preserve = hb.BufferFlags.PRESERVE_DEFAULT_IGNORABLES
    assert_segments(
        font, order, "https://pay\u200bpal.com",
        [("https://", "proto_ok"), ("pay", "root"), ("\u200b", "invis"), ("pal.com", "root")],
        "17a ZWSP inside URL (preserve default-ignorables)",
        flags=preserve,
    )
    assert_segments(
        font, order, "admin\u202e_check",
        [("admin", "prose"), ("\u202e", "invis"), ("_check", "prose")],
        "17b RLO Trojan Source (preserve default-ignorables)",
        flags=preserve,
    )

    # 18. Vietnamese & English normal prose (zero false positives)
    prose = "Xin chào user@gmail.com, giá 1.500.000đ, bản v1.2.3 và file report.pdf."
    assert_segments(
        font, order, prose,
        [(prose, "prose")],
        "18 Vietnamese & English prose",
    )

    ok, root, sub, path, bad, text = "proto_ok", "root", "sub", "path", "danger", "prose"
    brand, short, care = "brand", "short", "care"
    https = ("https://", ok)
    for name, segments in [
        # 21. Userinfo with any character browsers accept before "@"
        ("21a userinfo with !", [https, ("vietcombank.com.vn!@", bad), ("evil.xyz", care), ("/otp", path)]),
        ("21b userinfo with %2F", [https, ("google.com%2Flogin@", bad), ("evil.xyz", care), ("/", path)]),
        ("21c userinfo with & and =", [https, ("vietcombank.com.vn&x=1@", bad), ("evil.xyz", care)]),
        ("21d userinfo with quotes and brackets", [https, ("bank.vn\"'()[]{}<>^|`;+*~,$@", bad), ("evil.xyz", care)]),
        ("21e userinfo with accents and dashes", [https, ("ngân-hàng.vn–@", bad), ("evil.xyz", care)]),
        ("21f several @ signs", [https, ("bank.vn@x!@", bad), ("evil.xyz", care), ("/", path)]),
        ("21g @ after the path starts is not userinfo", [https, ("google.com", root), ("/a!@evil.xyz", path)]),
        # 22. Punctuation that browsers keep inside the host
        ("22a comma in host", [https, ("vietcombank", brand), (".com.vn,login.", sub), ("evil.xyz", care), ("/otp", path)]),
        ("22b percent-encoded dot in host", [https, ("google.com", sub), ("%2e", bad), ("login.", sub), ("evil.xyz", care), ("/", path)]),
        ("22c punctuation before a dot", [https, ("google.com!.", sub), ("evil.xyz", care), ("/", path)]),
        ("22d fraction slash in host", [https, ("google.com", sub), ("\u2044", bad), ("login.", sub), ("evil.xyz", care)]),
        ("22e division slash in host", [https, ("google.com", sub), ("\u2215", bad), ("login.", sub), ("evil.xyz", care)]),
        # 23. Ideographic dots separate labels
        ("23a U+3002", [https, ("google.com", sub), ("\u3002", bad), ("evil.xyz", care), ("/", path)]),
        ("23b U+FF0E", [https, ("google.com", sub), ("\uff0e", bad), ("evil.xyz", care), ("/", path)]),
        ("23c U+FF61 as last dot", [https, ("google.com.", sub), ("evil", root), ("\uff61", bad), ("xyz", root)]),
        ("23d ideographic full stop in prose", [("\u4f60\u597d\u3002\u518d\u89c1\u3002", text)]),
        ("23e lone U+3002 (Chromium splits the run here)", [("\u3002", bad)]),
        # 24. .vn suffixes from the Public Suffix List
        ("24a .id.vn", [https, ("login.", sub), ("cuahang.id.vn", root), ("/", path)]),
        ("24b .io.vn", [https, ("abc.io.vn", root)]),
        ("24c province", [https, ("www.", sub), ("abc.hanoi.vn", root)]),
        ("24d province with hyphen", [https, ("www.", sub), ("abc.baria-vungtau.vn", root)]),
        ("24e label that only ends like a suffix", [https, ("a.", sub), ("myid.vn", root)]),
        # 25. Accented Latin and look-alikes in the host
        ("25a vietcombạnk.com", [https, ("vietcomb", brand), ("ạ", bad), ("nk", brand), (".com", root), ("/login", path)]),
        ("25b accent in subdomain", [https, ("vietcomb", brand), ("ạ", bad), ("nk", brand), (".com.vn.", sub), ("evil.top", care)]),
        ("25c IPA g", [https, ("\u0261", bad), ("oogle.com", root), ("/", path)]),
        ("25d dotless i", [https, ("paypa", root), ("\u0131", bad), (".com", root)]),
        ("25e Vietnamese prose around a URL", [("Đăng nhập ", text), https, ("vietcombank.com.vn", root), (" nhé", text)]),
        # 26. Hosts that browsers parse as IPv4
        ("26a integer", [https, ("3107316997", bad), ("/admin", path)]),
        ("26b hex", [https, ("0xb9dc6504", bad), ("/admin", path)]),
        ("26c hex octets", [https, ("0xb9.0xdc.0x65.0x4", bad), (":80/", path)]),
        ("26d after userinfo", [https, ("bank.vn@3107316997", bad), ("/", path)]),
        ("26e digits then letters", [https, ("123abc.com", care)]),
        ("26f numeric second-level label", [https, ("www.", sub), ("24.com", root)]),
        ("26g 0x label is not last", [https, ("0x7f.org", root)]),
        # 27. Trailing dots
        ("27a FQDN dot", [https, ("evil.xyz", care), ("./login", path)]),
        ("27b end of sentence", [("Xem ", text), https, ("evil.xyz", care), (".", path)]),
        ("27c ellipsis", [https, ("evil.xyz", care), ("...", path)]),
        ("27d after multi-part suffix", [https, ("a.", sub), ("vietcombank.com.vn", root), (".:443/", path)]),
        # 28. Text that merely touches a URL stays clean
        ("28a comma", [https, ("evil.xyz", care), (", nhé", text)]),
        ("28b parentheses", [("(", text), https, ("evil.xyz", care), (").", text)]),
        ("28c curly quotes", [("“", text), https, ("evil.xyz", care), ("”, nhé", text)]),
        ("28d JavaScript", [("fetch('", text), https, ("a.com", root), ("').then(r)", text)]),
        ("28e JSON", [("[\"", text), https, ("a.com", root), ("\",\"b.com\"]", text)]),
        ("28f list of URLs", [https, ("a.com", root), (",", text), https, ("b.com", root)]),
        ("28g HTML", [("<b>", text), https, ("a.com", root), ("</b>", text)]),
        ("28h template literal", [https, ("a.com", root), ("${p}", text)]),
        # 29. Brand names outside their official domains (most hosts below come from public phishing warnings)
        ("29a brand as subdomain", [https, ("vpbank", brand), (".", sub), ("uudaikhachhang-chamsocthetructuyen.com.vn", root)]),
        ("29b brand inside the root", [https, ("bca", root), ("vneid", brand), (".com", root)]),
        ("29c brand with digits", [https, ("tiki", brand), ("886.vip", care)]),
        ("29d edge match", [https, ("dienluc", root), ("evn", brand), (".com", root)]),
        ("29e 0 for o", [https, ("vietc0mbank", brand), (".com", root)]),
        ("29f rn for m", [https, ("vietcornbank", brand), (".com", root)]),
        ("29g l for i", [https, ("bldv", brand), (".com.vn", root)]),
        ("29h upper case", [https, ("VIETCOMBANK", brand), (".TOP", care)]),
        ("29i Cyrillic letter", [https, ("vietcomb", brand), ("\u0430", bad), ("nk", brand), (".com", root)]),
        ("29j official name as decoy", [https, ("momo", brand), (".vn.", sub), ("evil.top", care)]),
        ("29k after userinfo", [https, ("a@", bad), ("shopee", brand), (".top", care)]),
        ("29l official subdomain", [https, ("e.", sub), ("acb.com.vn", root), ("/", path)]),
        ("29m any gov.vn host", [https, ("dichvucong.", sub), ("hanoi.gov.vn", root)]),
        ("29n short names need whole words", [https, ("vibecoding.dev", root)]),
        ("29o short names need whole words", [https, ("momoshop.com.tw", root)]),
        ("29p brand in the path", [https, ("a.com", root), ("/vietcombank", path)]),
        ("29q brand in prose", [("vietcombank.top", text)]),
        ("29r letter added", [https, ("www.", sub), ("vietcombaink", brand), (".com", root)]),
        ("29s letter dropped", [https, ("homcredit", brand), (".vn", root)]),
        ("29t letter replaced", [https, ("vietconbank", brand), (".com", root)]),
        ("29u digits alone are not a name", [https, ("2410.com", care)]),
        ("29v other companies: vcbs", [https, ("vcbs.com.vn", root)]),
        ("29w fake Vietcombank from an SMS warning", [https, ("vietcombank", brand), (".", sub), ("vn-cbs.xyz", care)]),
        # 29b. Government words and bait words
        ("29x government word", [https, ("dichvucong", brand), (".", sub), ("dulieuquocgia.com", root)]),
        ("29y government site outside .gov.vn", [https, ("xaydungchinhsach.", sub), ("chinhphu.vn", root)]),
        ("29z bait word", [https, ("vaytien", brand), ("24h.top", care)]),
        # 30. Free hosting
        ("30a brand on free hosting", [https, ("vietcombank", brand), (".vercel.app", care)]),
        ("30b three-part suffix", [https, ("x.", sub), ("shop.up.railway.app", care)]),
        ("30c the host itself", [https, ("vercel.app", root)]),
        # 31. Link shorteners
        ("31a bit.ly", [https, ("bit.ly", short), ("/3xYz", path)]),
        ("31b with subdomain", [https, ("www.", sub), ("tinyurl.com", short)]),
        ("31c not a shortener", [https, ("orbit.ly", root)]),
        ("31d not a shortener", [https, ("bit.", sub), ("ly.com", root)]),
    ]:
        assert_segments(font, order, "".join(t for t, _ in segments), segments, name)

    # 32. No official domain is ever marked
    brands = json.loads((ROOT / "src" / "brands.json").read_text(encoding="utf-8"))
    official = [d["domain"] for b in brands["brands"] for d in b["domains"]]
    official += [d["domain"] for d in brands["authorities"]["domains"]]
    official += ["vneid.gov.vn", "dichvucong.gov.vn", "dichvucong.baohiemxahoi.gov.vn", "thuedientu.gdt.gov.vn"]
    for domain in official:
        for host in (domain, f"www.{domain}", f"a.b-1.{domain}", domain.upper()):
            got = set(shape_buckets(font, order, f"https://{host}:443/x"))
            assert got <= {ok, root, sub, path}, f"FAIL [32 official domain] {host}: {got}"
    print(f"  PASS [32 none of {len(official)} official domains is marked]")

    # 33. I, l and 0 have distinct shapes in a host, and only there
    glyf = TTFont(str(FONT_PATH))["glyf"]
    def outline(gname: str) -> list:
        return list(glyf[gname].getCoordinates(glyf)[0])
    for ch, base in (("I", "I"), ("l", "l"), ("0", "zero")):
        host_glyph = shape_text(font, order, f"https://a{ch}a.com")[9][0]
        path_glyph = shape_text(font, order, f"https://a.com/{ch}")[-1][0]
        assert len(outline(host_glyph)) > len(outline(base)), f"FAIL [33 {ch}] same shape in host"
        assert outline(path_glyph) == outline(base), f"FAIL [33 {ch}] changed outside the host"
    print("  PASS [33 distinct I / l / 0 in hosts only]")

    # 19. ss01 diagnostic badge insertion
    def decode_glyph_names(text: str) -> str:
        shaped = shape_text(font, order, text, {"calt": True, "ss01": True})
        tt = TTFont(str(FONT_PATH))
        cmap = tt.getBestCmap()
        gn_to_ch = {gn: chr(cp) for cp, gn in cmap.items() if 0x20 <= cp <= 0x7E}
        out = []
        for gn, _ in shaped:
            base = gn.split(".", 1)[0]
            out.append(gn_to_ch.get(base, "?"))
        return "".join(out)

    for url, badge in [
        ("https://google.com@evil.xyz", "@[SPOOF]"),
        ("https://xn--pple-43d.com", "[IDN]xn--"),
        ("http://185.220.101.4/admin", "http://[NO-TLS][IP]185."),
        ("https://p\u0430ypal.com/login", "[HOMO]"),
        ("https://nh\u1ea1c.com", "nh[IDN]?c.com"),
        ("https://vietcomb\u1ea1nk.com", "https://[BRAND?]vietcomb[IDN]?nk.com"),
        ("https://login-bidv.top", "login-[BRAND?]bidv.top"),
        ("https://bit.ly/a", "https://[SHORT]bit.ly/a"),
        ("https://3107316997/", "https://[IP]3107316997/"),
        ("https://vcb.vn!@evil.xyz", "vcb.vn!@[SPOOF]evil.xyz"),
    ]:
        rendered = decode_glyph_names(url)
        assert badge in rendered, f"FAIL [19 ss01 {badge}] got {rendered!r}"
        if "[NO-TLS]" in badge:
            assert rendered.count("[NO-TLS]") == 1, f"FAIL [19 ss01 duplicate NO-TLS] got {rendered!r}"
        print(f"  PASS [19 ss01 {badge}] -> {rendered}")

    # 34. Badges, English (ss01) and Vietnamese (ss02)
    cmap = TTFont(str(FONT_PATH)).getBestCmap()
    to_char = {}
    for cp, gname in cmap.items():
        to_char.setdefault(gname, chr(cp))

    def rendered(text: str, *features: str) -> str:
        shaped = shape_text(font, order, text, {"calt": True, **{x: True for x in features}})
        return "".join(to_char[gn if gn in to_char else gn.split(".", 1)[0]] for gn, _ in shaped)

    for url, feature, expected in [
        ("https://bidv.top", "ss01", "https://[BRAND?]bidv.top"),
        ("https://vneid.cc", "ss01", "https://[GOV?]vneid.cc"),
        ("https://vaytien.top", "ss01", "https://[LURE?]vaytien.top"),
        ("https://bidv.top", "ss02", "https://[NHÁI?]bidv.top"),
        ("https://vneid.cc", "ss02", "https://[GIẢ CƠ QUAN?]vneid.cc"),
        ("https://vaytien.top", "ss02", "https://[MỒI NHỬ?]vaytien.top"),
        ("https://a.vn@evil.xyz", "ss02", "https://a.vn@[GIẢ MẠO]evil.xyz"),
        ("https://bit.ly/a", "ss02", "https://[LINK RÚT GỌN]bit.ly/a"),
        ("http://1.2.3.4/", "ss02", "http://[KHÔNG BẢO MẬT][SỐ IP]1.2.3.4/"),
        ("https://nhạc.com", "ss02", "https://nh[CHỮ LẠ]ạc.com"),
        ("https://a.com", "ss02", "https://a.com"),
    ]:
        got = rendered(url, feature)
        assert got == expected, f"FAIL [34 {feature}] {url}: {got!r}"
        print(f"  PASS [34 {feature}] {got}")

    # 35. Domains without a scheme (ss03), as in text messages
    for name, segments in [
        ("35a brand", [("Vao ", text), ("vietcombank", brand), (".", sub), ("vn-cbs.xyz", care), (" de mo khoa", text)]),
        ("35b path", [("bca", root), ("vneid", brand), (".com", root), ("/dk", path)]),
        ("35c official", [("Xem ", text), ("vietcombank.com.vn", root), (".", text)]),
        ("35d email", [("user@gmail.com, a.b@vcb.top", text)]),
        ("35e files, versions, money", [("report.pdf v1.2.3 1.500.000đ main.py", text)]),
        ("35f missing space after a full stop", [("xong rồi.em ơi, ok.so sánh", text)]),
        ("35g port", [("a.com", root), (":80/x", path)]),
        ("35h shortener", [("bit.ly", short), ("/x", path)]),
        ("35i with a scheme", [https, ("a.com", root), ("/b.com", path)]),
        ("35j sentence end", [("evil.top", care), (", nhé", text)]),
    ]:
        line = "".join(t for t, _ in segments)
        assert_segments(font, order, line, segments, name, {"calt": True, "ss03": True})
    assert_segments(font, order, "vietcombank.vn-cbs.xyz", [("vietcombank.vn-cbs.xyz", text)], "35k off by default")

    # 36. Dark palette
    cpal = TTFont(str(FONT_PATH))["CPAL"]
    assert len(cpal.palettes) == 2 and cpal.paletteTypes == [1, 2], "FAIL [36 palettes]"
    print("  PASS [36 light and dark palettes]")

    # 37. Percent-encoded dot (%2e / %2E) and %XX host obfuscation
    for name, segments in [
        ("37a microsoft.com%2eevil.xyz", [https, ("login.microsoft.com", sub), ("%2e", bad), ("evil.xyz", care), ("/x", path)]),
        ("37b vietcombank.com.vn%2eevil.xyz", [https, ("vietcombank", brand), (".com.vn", sub), ("%2e", bad), ("evil.xyz", care), ("/x", path)]),
        ("37c google%2ecom", [https, ("google", root), ("%2e", bad), ("com", root), ("/x", path)]),
        ("37d uppercase %2E", [https, ("google.com", sub), ("%2E", bad), ("evil.xyz", care), ("/x", path)]),
        ("37e %6f in host, %20 in path", [https, ("g", root), ("%6f", bad), ("ogle.com", root), ("/a%20b", path)]),
    ]:
        assert_segments(font, order, "".join(t for t, _ in segments), segments, name)

    # 38. Bracketed IPv6 literal hosts (whitelist [::1])
    http = ("http://", "proto_http")
    for name, segments in [
        ("38a IPv6 with http://", [http, ("[2001:db8::1]", bad), ("/admin", path)]),
        ("38b IPv6 mapped IPv4 + port", [https, ("[::ffff:192.0.2.1]", bad), (":8443/login", path)]),
        ("38c IPv6 localhost [::1] whitelisted", [http, ("[::1]", root), (":3000/api", path)]),
        ("38d userinfo @ IPv6", [https, ("bank.com@", bad), ("[2001:db8::1]", bad), ("/x", path)]),
        ("38e unclosed IPv6 reverts", [https, ("[abc", text)]),
        ("38f code bracket after URL", [("fetch('", text), https, ("a.com", root), ("')[0]", text)]),
    ]:
        assert_segments(font, order, "".join(t for t, _ in segments), segments, name)

    # 39. Simultaneous ss01 + ss02 must never duplicate badges
    for url, must_have, forbidden in [
        ("https://google.com@evil.xyz", "@[SPOOF]", "[GIẢ MẠO]"),
        ("http://185.220.101.4/a", "http://[NO-TLS][IP]185.", "[KHÔNG BẢO MẬT]"),
        ("http://[2001:db8::1]/a", "http://[NO-TLS][IP][2001:db8::1]/a", "[SỐ IP]"),
        ("https://login.microsoft.com%2eevil.xyz/x", "[SPOOF]%2e", "[GIẢ MẠO]"),
        ("https://bidv.top", "[BRAND?]bidv.top", "[NHÁI?]"),
    ]:
        got = rendered(url, "ss01", "ss02")
        assert must_have in got and forbidden not in got, f"FAIL [39 ss01+ss02] {url}: {got!r}"
        print(f"  PASS [39 ss01+ss02 no dup] -> {got}")

    # 40. "Check this" tier
    for name, segments in [
        ("40a cheap ending", [https, ("www.", sub), ("cat88.vip", care), ("/a", path)]),
        ("40b upper case", [https, ("FOO.XYZ", care)]),
        ("40c ending of another domain", [https, ("foo.", sub), ("top.com", root)]),
        ("40d three digits", [https, ("th6298.com", care)]),
        ("40e betting number", [https, ("ye88.com", care)]),
        ("40f digits in a subdomain only", [https, ("a6298.", sub), ("example.com", root)]),
        ("40g digits in the path only", [https, ("example.com", root), ("/6298", path)]),
        ("40h plain numbers", [https, ("outlook.", sub), ("office365.com", root)]),
        ("40i plain number inside a longer one", [https, ("bet1365.com", care)]),
        ("40j known site", [https, ("detail.", sub), ("1688.com", root)]),
        ("40k known site, brand in the subdomain", [https, ("vietcombank", brand), (".", sub), ("163.com", root)]),
        ("40l .vn is exempt", [https, ("www.", sub), ("thethao247.vn", root)]),
        ("40m .com.vn is exempt", [https, ("f8868.com.vn", root)]),
        ("40n vn as a word", [https, ("vn-cm.info", care)]),
        ("40o vn at the end", [https, ("shop-vn.com", care)]),
        ("40p fake gov.vn.com", [https, ("gov.", sub), ("vn.com", care)]),
        ("40q vn inside a name", [https, ("vnexpress.net", root)]),
        ("40r word", [https, ("shopkimcuong.com", care)]),
        ("40s after a brand", [https, ("bidv", brand), (".top", care)]),
        ("40t free hosting", [https, ("shop6298.vercel.app", care)]),
        ("40u localhost IP", [https, ("127.0.0.1", root)]),
    ]:
        assert_segments(font, order, "".join(t for t, _ in segments), segments, name)
    for site in brands["care"]["known_sites"]:
        assert set(shape_buckets(font, order, f"https://{site}")) == {ok, root}, f"FAIL [40 known site] {site}"
    for url, feature, expected in [
        ("https://foo.xyz/a", "ss01", "https://[CHECK]foo.xyz/a"),
        ("https://foo.xyz/a", "ss02", "https://[CẨN THẬN]foo.xyz/a"),
        ("https://bidv.xyz", "ss02", "https://[NHÁI?]bidv.xyz"),
    ]:
        got = rendered(url, feature)
        assert got == expected, f"FAIL [40 {feature}] {url}: {got!r}"
        print(f"  PASS [40 {feature}] {got}")

    # 20. calt OFF renders pure prose (no transformation)
    off_buckets = shape_buckets(font, order, "https://google.com@evil.xyz", {"calt": False})
    assert all(b == "prose" for b in off_buckets), f"FAIL [20 calt off] got {off_buckets}"
    print("  PASS [20 calt OFF leaves text unmodified]")

    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    main()
