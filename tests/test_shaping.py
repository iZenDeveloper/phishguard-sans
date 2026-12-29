#!/usr/bin/env python3
"""Automated HarfBuzz shaping test suite for PhishGuard Sans."""

from __future__ import annotations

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
    if gname.endswith(".proto_ok"):
        return "proto_ok"
    if gname.endswith(".proto_http"):
        return "proto_http"
    if gname.endswith(".sub"):
        return "sub"
    if gname.endswith(".root"):
        return "root"
    if gname.endswith((".danger", ".puny_start", ".ip_start", ".homo_start")):
        return "danger"
    if gname.endswith(".path"):
        return "path"
    if "." in gname:
        suf = gname.split(".", 1)[1]
        if suf in ("auth", "uinfo", "tld", "tld_end", "ip1", "ip2", "ip3", "ip4", "conf_only") or suf.endswith(("_al", "_ar")):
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
        font, order, "https://ebank.portal.vcb.com.vn/login",
        [("https://", "proto_ok"), ("ebank.portal.", "sub"), ("vcb.com.vn", "root"), ("/login", "path")],
        "02 legitimate .com.vn",
    )

    # 3. Subdomain spoofing with .com.vn decoy
    assert_segments(
        font, order, "https://vcb.com.vn.secure-login.phish.top/otp",
        [("https://", "proto_ok"), ("vcb.com.vn.secure-login.", "sub"), ("phish.top", "root"), ("/otp", "path")],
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
        [("https://", "proto_ok"), ("sub.", "sub"), ("evil.xyz", "root"), (":8443/api?next=https://google.com", "path")],
        "06 port and embedded query URL",
    )

    # 7. Userinfo @ spoofing
    assert_segments(
        font, order, "https://www.google.com@evil.xyz/signin",
        [("https://", "proto_ok"), ("www.google.com@", "danger"), ("evil.xyz", "root"), ("/signin", "path")],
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
        [("https://", "proto_ok"), ("192.168", "root")],
        "16d incomplete 2-octet host not IPv4",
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
    ]:
        rendered = decode_glyph_names(url)
        assert badge in rendered, f"FAIL [19 ss01 {badge}] got {rendered!r}"
        if "[NO-TLS]" in badge:
            assert rendered.count("[NO-TLS]") == 1, f"FAIL [19 ss01 duplicate NO-TLS] got {rendered!r}"
        print(f"  PASS [19 ss01 {badge}] -> {rendered}")

    # 20. calt OFF renders pure prose (no transformation)
    off_buckets = shape_buckets(font, order, "https://google.com@evil.xyz", {"calt": False})
    assert all(b == "prose" for b in off_buckets), f"FAIL [20 calt off] got {off_buckets}"
    print("  PASS [20 calt OFF leaves text unmodified]")

    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    main()
