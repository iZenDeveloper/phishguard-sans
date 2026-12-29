#!/usr/bin/env python3
"""Compile PhishGuard Sans (TTF + WOFF2): an offline, zero-JS anti-phishing OpenType font.

Uses pure GSUB + COLRv0/CPALv0 tables derived from Inter (SIL OFL 1.1) to:
  - Spotlight the true registrable root domain (eTLD+1), incl. multi-part eTLDs (.com.vn, .co.uk, ...)
  - Dim deceptive subdomains and URL path/port/query segments
  - Flag userinfo spoofing (https://google.com@evil.xyz)
  - Flag punycode IDN labels (xn--...)
  - Flag Cyrillic/Greek homographs (both mixed-script single-run and isolated confusable runs)
  - Flag raw IPv4 hosts (whitelisting 127.0.0.1) and insecure http:// schemes
  - Reveal invisible / Trojan Source Bidi control characters as visible crimson [!] badges
  - Provide optional ss01 diagnostic badges ([SPOOF], [IDN], [IP], [HOMOGRAPH], [NO-TLS])
"""

from __future__ import annotations

import shutil
import unicodedata
from pathlib import Path

from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.recordingPen import DecomposingRecordingPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.subset import Options as SubsetOptions
from fontTools.subset import Subsetter
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables.C_O_L_R_ import LayerRecord
from fontTools.ttLib.tables.C_P_A_L_ import Color
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"
DIST_DIR = ROOT / "dist"
BASE_VF = ASSETS_DIR / "Inter-VF.ttf"
OFL_SRC = ASSETS_DIR / "OFL.txt"

# Color palette (CPAL v0)
PALETTE_HEX = [
    "#64748b",  # 0: slate-500 — https:// and :port/path
    "#94a3b8",  # 1: slate-400 — faded deceptive subdomains
    "#1e3a8a",  # 2: blue-900 — bold root domain ink
    "#dbeafe",  # 3: blue-100 — root domain pill background
    "#b91c1c",  # 4: red-700 — bold phishing threat ink
    "#fee2e2",  # 5: red-100 — phishing threat pill background
    "#b45309",  # 6: amber-700 — bold insecure http:// ink
    "#fef3c7",  # 7: amber-100 — insecure http:// pill background
    "#ffffff",  # 8: white — Trojan Source badge ink
    "#dc2626",  # 9: red-600 — Trojan Source solid pill background
]

INVISIBLE_CODEPOINTS = [
    0x200B,  # ZWSP
    0x200C,  # ZWNJ
    0x200D,  # ZWJ
    0xFEFF,  # BOM / ZWNBSP
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
]

CYR_CONFUSABLES_CHARS = "аеорсхуіјѕӏАВСЕНКМОРТХІ"
GRK_CONFUSABLES_CHARS = "αεικνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΧ"

MULTI_PART_ETLDS = [
    # Vietnam
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "int.vn", "biz.vn", "info.vn", "pro.vn", "health.vn",
    # Global
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "org.au", "net.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.sg", "org.sg", "gov.sg",
    "com.br", "co.kr", "com.tw", "com.hk", "com.cn",
    "co.in", "co.id", "co.th", "com.my", "com.ph",
    "co.nz", "co.za", "com.tr", "com.mx",
]

PATH_CHARS_STR = (
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
    "-_.~:/?#[]@!$&'()*+,;=%"
)


def hex_to_color(h: str) -> Color:
    h = h.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return Color(blue=b, green=g, red=r, alpha=255)


def dedup(seq: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in seq:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def build_subset_codepoints() -> list[int]:
    cps: set[int] = set()
    cps.update(range(0x0020, 0x007F))  # Printable ASCII
    cps.update(range(0x00A0, 0x0180))  # Latin-1 + Latin Extended-A
    cps.update(range(0x0180, 0x0250))  # Latin Extended-B (Vietnamese đ, ơ, ư...)
    cps.update(range(0x1EA0, 0x1EFA))  # Latin Extended Additional (Vietnamese tones)
    cps.update(range(0x0370, 0x0400))  # Greek
    cps.update(range(0x0400, 0x0500))  # Cyrillic
    cps.update(range(0x2000, 0x2070))  # General punctuation & invisible controls
    cps.update(range(0x2190, 0x2200))  # Arrows
    cps.add(0xFEFF)
    cps.add(0x20AB)  # Vietnamese Dong sign ₫
    cps.add(0x20AC)  # Euro €
    cps.add(0x2713)  # Check mark
    return sorted(cps)


def instantiate_and_subset(axes: dict[str, float], unicodes: list[int]) -> TTFont:
    vf = TTFont(str(BASE_VF))
    static = instantiateVariableFont(vf, axes, inplace=False, overlap=True)
    opts = SubsetOptions()
    opts.layout_features = ["kern"]
    opts.notdef_outline = True
    opts.name_IDs = ["*"]
    opts.name_languages = ["*"]
    opts.glyph_names = False
    subsetter = Subsetter(options=opts)
    subsetter.populate(unicodes=unicodes)
    subsetter.subset(static)
    return static


def copy_decomposed_glyph(
    src_font: TTFont,
    src_name: str,
    dst_font: TTFont,
    dst_name: str,
    shift_x: int = 0,
    override_advance: int | None = None,
) -> int:
    """Copy glyph outline from src_font to dst_font, decomposing all composites."""
    src_gset = src_font.getGlyphSet()
    src_hmtx = src_font["hmtx"].metrics
    dst_glyf = dst_font["glyf"]
    dst_hmtx = dst_font["hmtx"].metrics
    dst_order = dst_font.getGlyphOrder()

    adv, lsb = src_hmtx[src_name]
    if override_advance is not None:
        adv = override_advance

    rec = DecomposingRecordingPen(src_gset)
    src_gset[src_name].draw(rec)

    tt_pen = TTGlyphPen(None)
    if shift_x:
        t_pen = TransformPen(tt_pen, (1, 0, 0, 1, shift_x, 0))
        rec.replay(t_pen)
    else:
        rec.replay(tt_pen)

    glyph = tt_pen.glyph()
    dst_glyf[dst_name] = glyph

    if glyph.numberOfContours > 0:
        bpen = BoundsPen(None)
        if shift_x:
            tbpen = TransformPen(bpen, (1, 0, 0, 1, shift_x, 0))
            rec.replay(tbpen)
        else:
            rec.replay(bpen)
        new_lsb = int(round(bpen.bounds[0])) if bpen.bounds else 0
    else:
        new_lsb = 0

    dst_hmtx[dst_name] = (adv, new_lsb)
    if dst_name not in dst_order:
        dst_order.append(dst_name)
    dst_font.setGlyphOrder(dst_order)
    return adv


def ensure_pill_glyph(
    font: TTFont,
    pill_cache: dict[int, str],
    adv: int,
    ymin: int,
    ymax: int,
) -> str:
    """Create a seamless full-advance rectangle pill glyph for COLRv0 backgrounds."""
    if adv in pill_cache:
        return pill_cache[adv]
    name = f"pill_w{adv}"
    pen = TTGlyphPen(None)
    # Clockwise winding for TrueType outer contour
    pen.moveTo((0, ymin))
    pen.lineTo((0, ymax))
    pen.lineTo((adv, ymax))
    pen.lineTo((adv, ymin))
    pen.closePath()
    font["glyf"][name] = pen.glyph()
    font["hmtx"].metrics[name] = (adv, 0)
    order = font.getGlyphOrder()
    if name not in order:
        order.append(name)
        font.setGlyphOrder(order)
    pill_cache[adv] = name
    return name


def update_name_table(font: TTFont) -> None:
    name_tbl = font["name"]
    records = {
        0: "Copyright 2020 The Inter Project Authors (SIL OFL 1.1). Modified as PhishGuard Sans.",
        1: "PhishGuard Sans",
        2: "Regular",
        3: "PhishGuard Sans v0.100",
        4: "PhishGuard Sans Regular",
        5: "Version 0.100",
        6: "PhishGuardSans-Regular",
        10: (
            "Anti-phishing OpenType font using pure GSUB + COLRv0/CPALv0 tables. "
            "Spotlights registrable root domains (eTLD+1), dims subdomains, flags "
            "userinfo (@), punycode (xn--), Cyrillic/Greek homographs, raw IPv4, "
            "insecure http://, and invisible Trojan Source characters. Derived from Inter."
        ),
        13: "Licensed under the SIL Open Font License, Version 1.1. Derived from Inter.",
        14: "https://openfontlicense.org/",
    }
    for nid, text in records.items():
        name_tbl.setName(text, nid, 3, 1, 0x0409)
    # Remove any leftover Mac/other legacy names that conflict with IDs 1,2,4,6
    name_tbl.names = [
        n for n in name_tbl.names
        if not (n.platformID == 1 and n.nameID in (1, 2, 4, 6))
    ]


def build_fea(ctx: dict) -> str:
    """Generate the Adobe Feature File (.fea) implementing the anti-phishing state machine."""
    lines: list[str] = []
    add = lines.append

    def cls(name: str, glyphs: list[str]) -> None:
        add(f"@{name} = [{' '.join(glyphs)}];")

    # Language systems so HarfBuzz / CoreText / DirectWrite activate calt + ss01 across scripts
    add("languagesystem DFLT dflt;")
    add("languagesystem latn dflt;")
    add("languagesystem cyrl dflt;")
    add("languagesystem grek dflt;")
    add("")

    # Helper classes
    cls("URL_PRECEDER", ctx["url_preceder"])
    cls("AUTH_SRC", ctx["auth_src"])
    cls("AUTH_ALL", ctx["auth_all"])
    cls("UINFO_ALL", ctx["uinfo_all"])
    cls("PATH_START_SRC", ctx["path_start_src"])
    cls("PATH_START_DST", ctx["path_start_dst"])
    cls("PATH_SRC", ctx["path_src"])
    cls("PATH_DST", ctx["path_dst"])
    cls("PATH_ALL", ctx["path_all"])
    cls("AUTH_PATHABLE", ctx["auth_pathable"])
    cls("PATH_FROM_AUTH", ctx["path_from_auth"])

    # IPv4 classes
    cls("DIGIT_AUTH", ctx["digit_auth"])
    cls("DIGIT_IP1", ctx["digit_ip1"])
    cls("DIGIT_IP2", ctx["digit_ip2"])
    cls("DIGIT_IP3", ctx["digit_ip3"])
    cls("DIGIT_IP4", ctx["digit_ip4"])
    cls("DIGIT_IP_START", ctx["digit_ip_start"])
    cls("IP_123", ctx["ip_123"])
    cls("AUTH_FROM_IP123", ctx["auth_from_ip123"])
    cls("IP_ALL", ctx["ip_all"])
    cls("AUTH_FROM_IP", ctx["auth_from_ip"])
    cls("DANGER_FROM_IP", ctx["danger_from_ip"])
    cls("ROOT_FROM_IP", ctx["root_from_ip"])

    # Host / eTLD classes
    cls("HOST_AUTH", ctx["host_auth"])
    cls("HOST_AND_DOT_AUTH", ctx["host_and_dot_auth"])
    cls("HOST_AND_DOT_TLD", ctx["host_and_dot_tld"])
    cls("HOST_TLD", ctx["host_tld"])
    cls("HOST_TLD_END", ctx["host_tld_end"])
    cls("HOST_TLD_ALL", ctx["host_tld_all"])
    cls("HOST_ROOT_FROM_AUTH", ctx["host_root_from_auth"])
    cls("HOST_ROOT", ctx["host_root"])
    cls("HOST_AND_DOT_SUB", ctx["host_and_dot_sub"])
    cls("HOST_ROOT_FROM_TLD", ctx["host_root_from_tld"])
    cls("HOST_SUB_OR_ROOT", ctx["host_sub_or_root"])
    cls("HOST_DANGER_FROM_SR", ctx["host_danger_from_sr"])
    cls("HOST_DANGER", ctx["host_danger"])

    # Punycode
    cls("PUNY_TRIGGER", ctx["puny_trigger"])
    cls("PUNY_X_SRC", ctx["puny_x_src"])
    cls("PUNY_X_DST", ctx["puny_x_dst"])

    # Homograph (mixed-script)
    cls("ASCII_LETTER_SR", ctx["ascii_letter_sr"])
    cls("PROP_SRC", ctx["prop_src"])
    cls("PROP_AL", ctx["prop_al"])
    cls("PROP_AR", ctx["prop_ar"])
    cls("PROP_AL_ALL", ctx["prop_al_all"])
    cls("PROP_AR_ALL", ctx["prop_ar_all"])
    cls("PROP_BACK_SRC", ctx["prop_back_src"])
    cls("PROP_BACK_DST", ctx["prop_back_dst"])

    # Homograph (isolated confusable runs)
    cls("CYR_GRK_OTHER", ctx["cyr_grk_other"])
    cls("CYR_GRK_CONF", ctx["cyr_grk_conf"])
    cls("CONF_CAND", ctx["conf_cand"])
    cls("CONF_DANGER", ctx["conf_danger"])

    # Homograph start marker (for ss01)
    cls("NONLATIN_DANGER", ctx["nonlatin_danger"])
    cls("NONLATIN_HOMO_START", ctx["nonlatin_homo_start"])
    cls("NONLATIN_DANGER_ALL", ctx["nonlatin_danger_all"])

    # Finalize userinfo
    cls("DANGER_FROM_UINFO", ctx["danger_from_uinfo"])

    # Scheme helper classes
    cls("SCHEME_OK_SRC", ctx["scheme_ok_src"])
    cls("SCHEME_OK_DST", ctx["scheme_ok_dst"])
    cls("SCHEME_HTTP_SRC", ctx["scheme_http_src"])
    cls("SCHEME_HTTP_DST", ctx["scheme_http_dst"])
    add("")

    # Helper lookups (invoked only from contextual rules — NOT attached directly to calt)
    g = ctx["gn"]
    add("lookup lk_h_to_proto_ok {")
    add("    sub @SCHEME_OK_SRC by @SCHEME_OK_DST;")
    add("} lk_h_to_proto_ok;")
    add("")
    add("lookup lk_h_to_proto_http {")
    add("    sub @SCHEME_HTTP_SRC by @SCHEME_HTTP_DST;")
    add("} lk_h_to_proto_http;")
    add("")
    add("lookup lk_h_auth_to_tld {")
    add("    sub @HOST_AND_DOT_AUTH by @HOST_AND_DOT_TLD;")
    add("} lk_h_auth_to_tld;")
    add("")
    add("lookup lk_h_ip_to_root {")
    add("    sub @IP_ALL by @ROOT_FROM_IP;")
    add("} lk_h_ip_to_root;")
    add("")
    add("lookup lk_h_puny_x {")
    add("    sub @PUNY_X_SRC by @PUNY_X_DST;")
    add("} lk_h_puny_x;")
    add("")
    add("lookup lk_h_sr_to_danger {")
    add("    sub @HOST_SUB_OR_ROOT by @HOST_DANGER_FROM_SR;")
    add("} lk_h_sr_to_danger;")
    add("")

    # --- Pipeline lookups inside feature calt ---
    add("lookup lk_scheme useExtension {")
    h, H = g["h"], g["H"]
    t, T = g["t"], g["T"]
    p, P = g["p"], g["P"]
    s, S = g["s"], g["S"]
    col, sl = g[":"], g["/"]
    add(f"    ignore sub @URL_PRECEDER [{h} {H}]' [{t} {T}] [{t} {T}] [{p} {P}];")
    add(
        f"    sub [{h} {H}]' lookup lk_h_to_proto_ok "
        f"[{t} {T}]' lookup lk_h_to_proto_ok "
        f"[{t} {T}]' lookup lk_h_to_proto_ok "
        f"[{p} {P}]' lookup lk_h_to_proto_ok "
        f"[{s} {S}]' lookup lk_h_to_proto_ok "
        f"{col}' lookup lk_h_to_proto_ok "
        f"{sl}' lookup lk_h_to_proto_ok "
        f"{sl}' lookup lk_h_to_proto_ok;"
    )
    add(
        f"    sub [{h} {H}]' lookup lk_h_to_proto_http "
        f"[{t} {T}]' lookup lk_h_to_proto_http "
        f"[{t} {T}]' lookup lk_h_to_proto_http "
        f"[{p} {P}]' lookup lk_h_to_proto_http "
        f"{col}' lookup lk_h_to_proto_http "
        f"{sl}' lookup lk_h_to_proto_http "
        f"{sl}' lookup lk_h_to_proto_http;"
    )
    add("} lk_scheme;")
    add("")

    # 2. Mark authority (host + optional userinfo + optional :port)
    add("lookup lk_mark_auth useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.proto_http @AUTH_ALL] @AUTH_SRC' by @AUTH_ALL;")
    add("} lk_mark_auth;")
    add("")

    # 3. Mark userinfo (@ spoofing)
    at_auth = f"{g['@']}.auth"
    at_uinfo = f"{g['@']}.uinfo"
    add("lookup lk_uinfo_mark_at {")
    add(f"    sub {at_auth} by {at_uinfo};")
    add("} lk_uinfo_mark_at;")
    add("")
    add("lookup lk_uinfo_back useExtension {")
    add("    rsub @AUTH_ALL' @UINFO_ALL by @UINFO_ALL;")
    add("} lk_uinfo_back;")
    add("")

    # 4. Strip port (:8080) to .path (userinfo colons already moved to .uinfo)
    col_auth = f"{col}.auth"
    col_path = f"{col}.path"
    add("lookup lk_strip_port_colon {")
    add(f"    sub {col_auth} by {col_path};")
    add("} lk_strip_port_colon;")
    add("")
    add("lookup lk_strip_port_rest useExtension {")
    add("    sub @PATH_ALL @AUTH_PATHABLE' by @PATH_FROM_AUTH;")
    add("} lk_strip_port_rest;")
    add("")

    # 5. Mark path / query / fragment
    add("lookup lk_mark_path_start useExtension {")
    add("    sub [@AUTH_ALL @UINFO_ALL @PATH_ALL] @PATH_START_SRC' by @PATH_START_DST;")
    add("} lk_mark_path_start;")
    add("")
    add("lookup lk_mark_path_fwd useExtension {")
    add("    sub @PATH_ALL @PATH_SRC' by @PATH_DST;")
    add("} lk_mark_path_fwd;")
    add("")

    # 6. Detect candidate IPv4 host (4 dot-separated digit octets)
    dot_auth = f"{g['.']}.auth"
    dot_ip1, dot_ip2, dot_ip3 = f"{g['.']}.ip1", f"{g['.']}.ip2", f"{g['.']}.ip3"
    add("lookup lk_ipv4_forward useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.proto_http {at_uinfo} @DIGIT_IP1] @DIGIT_AUTH' by @DIGIT_IP1;")
    add(f"    sub @DIGIT_IP1 {dot_auth}' by {dot_ip1};")
    add(f"    sub [{dot_ip1} @DIGIT_IP2] @DIGIT_AUTH' by @DIGIT_IP2;")
    add(f"    sub @DIGIT_IP2 {dot_auth}' by {dot_ip2};")
    add(f"    sub [{dot_ip2} @DIGIT_IP3] @DIGIT_AUTH' by @DIGIT_IP3;")
    add(f"    sub @DIGIT_IP3 {dot_auth}' by {dot_ip3};")
    add(f"    sub [{dot_ip3} @DIGIT_IP4] @DIGIT_AUTH' by @DIGIT_IP4;")
    add("} lk_ipv4_forward;")
    add("")

    # 7. Validate IPv4: revert trailing non-IP / incomplete (<4 octet), whitelist 127.0.0.1, mark danger
    add("lookup lk_ipv4_incomplete_fwd useExtension {")
    add("    ignore sub @IP_123' @IP_ALL;")
    add("    sub @IP_123' by @AUTH_FROM_IP123;")
    add("} lk_ipv4_incomplete_fwd;")
    add("")
    add("lookup lk_ipv4_revert_bwd useExtension {")
    add("    rsub @IP_ALL' @AUTH_ALL by @AUTH_FROM_IP;")
    add("} lk_ipv4_revert_bwd;")
    add("")
    d1, d2, d7, d0 = g["1"], g["2"], g["7"], g["0"]
    add("lookup lk_ipv4_whitelist_localhost useExtension {")
    add(
        f"    ignore sub {d1}.ip1' {d2}.ip1' {d7}.ip1' {dot_ip1}' "
        f"{d0}.ip2' {dot_ip2}' {d0}.ip3' {dot_ip3}' {d1}.ip4' @DIGIT_IP4;"
    )
    add(
        f"    sub {d1}.ip1' lookup lk_h_ip_to_root "
        f"{d2}.ip1' lookup lk_h_ip_to_root "
        f"{d7}.ip1' lookup lk_h_ip_to_root "
        f"{dot_ip1}' lookup lk_h_ip_to_root "
        f"{d0}.ip2' lookup lk_h_ip_to_root "
        f"{dot_ip2}' lookup lk_h_ip_to_root "
        f"{d0}.ip3' lookup lk_h_ip_to_root "
        f"{dot_ip3}' lookup lk_h_ip_to_root "
        f"{d1}.ip4' lookup lk_h_ip_to_root;"
    )
    add("} lk_ipv4_whitelist_localhost;")
    add("")
    add("lookup lk_ipv4_mark_start useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.proto_http {at_uinfo}] @DIGIT_IP1' by @DIGIT_IP_START;")
    add("} lk_ipv4_mark_start;")
    add("")
    add("lookup lk_ipv4_to_danger {")
    add("    sub @IP_ALL by @DANGER_FROM_IP;")
    add("} lk_ipv4_to_danger;")
    add("")

    # 8. Mark rightmost label as TLD
    add("lookup lk_mark_tld_end useExtension {")
    add("    ignore sub @HOST_AUTH' @HOST_AND_DOT_AUTH;")
    add("    sub @HOST_AUTH' by @HOST_TLD_END;")
    add("} lk_mark_tld_end;")
    add("")
    add("lookup lk_spread_tld useExtension {")
    add("    rsub @HOST_AUTH' @HOST_TLD_ALL by @HOST_TLD;")
    add("} lk_spread_tld;")
    add("")

    # 9. Extend TLD for curated multi-part eTLDs (e.g. .com.vn, .co.uk)
    add("lookup lk_multipart_etld useExtension {")
    for etld in MULTI_PART_ETLDS:
        parts = etld.split(".")
        assert len(parts) == 2
        sld, tld = parts
        seq: list[str] = [dot_auth]
        for ch in sld:
            seq.append(f"[{g[ch.lower()]}.auth {g[ch.upper()]}.auth]' lookup lk_h_auth_to_tld")
        seq.append(f"{dot_auth}' lookup lk_h_auth_to_tld")
        for idx, ch in enumerate(tld):
            suf = "tld_end" if idx == len(tld) - 1 else "tld"
            seq.append(f"[{g[ch.lower()]}.{suf} {g[ch.upper()]}.{suf}]")
        add(f"    sub {' '.join(seq)};")
    add("} lk_multipart_etld;")
    add("")

    # 10. Mark root domain label (eTLD+1) and dim remaining subdomains
    dot_root = f"{g['.']}.root"
    add("lookup lk_mark_root_dot useExtension {")
    add(f"    rsub {dot_auth}' @HOST_TLD_ALL by {dot_root};")
    add("} lk_mark_root_dot;")
    add("")
    add("lookup lk_spread_root useExtension {")
    add(f"    rsub @HOST_AUTH' [{dot_root} @HOST_ROOT] by @HOST_ROOT_FROM_AUTH;")
    add("} lk_spread_root;")
    add("")
    add("lookup lk_tld_to_root {")
    add("    sub @HOST_TLD_ALL by @HOST_ROOT_FROM_TLD;")
    add(f"    sub {g['.']}.tld by {dot_root};")
    add("} lk_tld_to_root;")
    add("")
    add("lookup lk_sub_finalize {")
    add("    sub @HOST_AND_DOT_AUTH by @HOST_AND_DOT_SUB;")
    add("} lk_sub_finalize;")
    add("")

    # 11. Punycode (xn--) detection inside any host label
    x_lo, x_hi = g["x"], g["X"]
    n_lo, n_hi = g["n"], g["N"]
    hy = g["-"]
    add("lookup lk_punycode_start useExtension {")
    add(
        f"    sub @PUNY_TRIGGER "
        f"[{x_lo}.sub {x_hi}.sub {x_lo}.root {x_hi}.root]' lookup lk_h_puny_x "
        f"[{n_lo}.sub {n_hi}.sub {n_lo}.root {n_hi}.root]' lookup lk_h_sr_to_danger "
        f"[{hy}.sub {hy}.root]' lookup lk_h_sr_to_danger "
        f"[{hy}.sub {hy}.root]' lookup lk_h_sr_to_danger;"
    )
    add("} lk_punycode_start;")
    add("")
    add("lookup lk_punycode_fwd useExtension {")
    add(f"    sub [{x_lo}.puny_start {x_hi}.puny_start @HOST_DANGER] @HOST_SUB_OR_ROOT' by @HOST_DANGER_FROM_SR;")
    add("} lk_punycode_fwd;")
    add("")

    # 12. Homograph mixed-script detection (single-run shapers: catches pаypal.com AND аррӏе.com)
    add("lookup lk_homo_mixed_fwd useExtension {")
    add("    sub [@ASCII_LETTER_SR @PROP_AL_ALL] @PROP_SRC' by @PROP_AL;")
    add("} lk_homo_mixed_fwd;")
    add("")
    add("lookup lk_homo_mixed_bwd useExtension {")
    add("    rsub @PROP_SRC' [@ASCII_LETTER_SR @PROP_AR_ALL] by @PROP_AR;")
    add("} lk_homo_mixed_bwd;")
    add("")
    add("lookup lk_homo_mixed_finalize {")
    add("    sub @PROP_BACK_SRC by @PROP_BACK_DST;")
    add("} lk_homo_mixed_finalize;")
    add("")

    # 13. Homograph isolated confusable runs (handles Chromium/Safari script-run splitting!)
    add("lookup lk_homo_iso_mark {")
    add("    sub @CYR_GRK_CONF by @CONF_CAND;")
    add("} lk_homo_iso_mark;")
    add("")
    add("lookup lk_homo_iso_fwd useExtension {")
    add("    sub [@CYR_GRK_OTHER @CYR_GRK_CONF] @CONF_CAND' by @CYR_GRK_CONF;")
    add("} lk_homo_iso_fwd;")
    add("")
    add("lookup lk_homo_iso_bwd useExtension {")
    add("    rsub @CONF_CAND' [@CYR_GRK_OTHER @CYR_GRK_CONF] by @CYR_GRK_CONF;")
    add("} lk_homo_iso_bwd;")
    add("")
    add("lookup lk_homo_iso_danger {")
    add("    sub @CONF_CAND by @CONF_DANGER;")
    add("} lk_homo_iso_danger;")
    add("")

    # 14. Mark first glyph of each homograph danger run (for ss01) & finalize userinfo -> danger
    add("lookup lk_homo_start useExtension {")
    add("    ignore sub @NONLATIN_DANGER_ALL @NONLATIN_DANGER';")
    add("    sub @NONLATIN_DANGER' by @NONLATIN_HOMO_START;")
    add("} lk_homo_start;")
    add("")
    add("lookup lk_uinfo_to_danger {")
    add("    sub @UINFO_ALL by @DANGER_FROM_UINFO;")
    add("} lk_uinfo_to_danger;")
    add("")

    # Attach lookups in strict order inside feature calt
    calt_lookups = [
        "lk_scheme",
        "lk_mark_auth",
        "lk_uinfo_mark_at",
        "lk_uinfo_back",
        "lk_strip_port_colon",
        "lk_strip_port_rest",
        "lk_mark_path_start",
        "lk_mark_path_fwd",
        "lk_ipv4_forward",
        "lk_ipv4_incomplete_fwd",
        "lk_ipv4_revert_bwd",
        "lk_ipv4_whitelist_localhost",
        "lk_ipv4_mark_start",
        "lk_ipv4_to_danger",
        "lk_mark_tld_end",
        "lk_spread_tld",
        "lk_multipart_etld",
        "lk_mark_root_dot",
        "lk_spread_root",
        "lk_tld_to_root",
        "lk_sub_finalize",
        "lk_punycode_start",
        "lk_punycode_fwd",
        "lk_homo_mixed_fwd",
        "lk_homo_mixed_bwd",
        "lk_homo_mixed_finalize",
        "lk_homo_iso_mark",
        "lk_homo_iso_fwd",
        "lk_homo_iso_bwd",
        "lk_homo_iso_danger",
        "lk_homo_start",
        "lk_uinfo_to_danger",
    ]
    add("feature calt {")
    for lk in calt_lookups:
        add(f"    lookup {lk};")
    add("} calt;")
    add("")

    # Optional diagnostic badges via ss01
    def badge_d(text: str) -> str:
        return " ".join(f"{g[c]}.danger" for c in text)

    def badge_h(text: str) -> str:
        return " ".join(f"{g[c]}.proto_http" for c in text)

    add(f"lookup lk_h_badge_no_tls {{")
    add(f"    sub {sl}.proto_http by {sl}.proto_http {badge_h('[NO-TLS]')};")
    add(f"}} lk_h_badge_no_tls;")
    add("")
    add("feature ss01 {")
    add(f"    sub {g['@']}.danger by {g['@']}.danger {badge_d('[SPOOF]')};")
    add(f"    sub {g['x']}.puny_start by {badge_d('[IDN]')} {g['x']}.danger;")
    add(f"    sub {g['X']}.puny_start by {badge_d('[IDN]')} {g['X']}.danger;")
    for d in "0123456789":
        dg = g[d]
        add(f"    sub {dg}.ip_start by {badge_d('[IP]')} {dg}.danger;")
    for hg in ctx["nonlatin_base_list"]:
        add(f"    sub {hg}.homo_start by {badge_d('[HOMO]')} {hg}.danger;")
    add(f"    lookup lk_ss01_no_tls {{")
    add(f"        ignore sub {sl}.proto_http' {sl}.proto_http;")
    add(f"        sub {sl}.proto_http' lookup lk_h_badge_no_tls;")
    add(f"    }} lk_ss01_no_tls;")
    add("} ss01;")
    add("")
    return "\n".join(lines)


def build_font() -> None:
    print("1/6 Instantiating Inter variable font (wght=400 & wght=700, opsz=14)...")
    unicodes = build_subset_codepoints()
    reg = instantiate_and_subset({"wght": 400.0, "opsz": 14.0}, unicodes)
    bold = instantiate_and_subset({"wght": 700.0, "opsz": 14.0}, unicodes)

    upm = reg["head"].unitsPerEm
    pill_ymin = int(round(-0.22 * upm))
    pill_ymax = int(round(0.88 * upm))
    print(f"    UPM={upm}, pill vertical bounds=[{pill_ymin}, {pill_ymax}]")

    # Remove Inter's existing GSUB so our calt/ss01 pipeline owns shaping cleanly
    if "GSUB" in reg:
        del reg["GSUB"]

    # Map codepoints -> glyph names
    cmap = reg.getBestCmap()
    gn: dict[str, str] = {}
    for ch in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~:/?#[]@!$&'()*+,;=% ":
        gn[ch] = cmap[ord(ch)]

    # Collect character sets
    ascii_letters_gns = dedup([gn[c] for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"])
    digits_gns = dedup([gn[c] for c in "0123456789"])
    ascii_host_gns = dedup(ascii_letters_gns + digits_gns + [gn["-"], gn["_"]])
    path_gns = dedup([gn[c] for c in PATH_CHARS_STR])

    lat_set = set(ascii_letters_gns)
    cyr_grk_conf_gns = dedup(
        [
            cmap[ord(c)]
            for c in (CYR_CONFUSABLES_CHARS + GRK_CONFUSABLES_CHARS)
            if ord(c) in cmap and cmap[ord(c)] not in lat_set
        ]
    )
    conf_set = set(cyr_grk_conf_gns)
    cyr_grk_other_gns = dedup(
        [
            cmap[cp]
            for cp in sorted(cmap)
            if (0x0370 <= cp <= 0x03FF or 0x0400 <= cp <= 0x04FF)
            and unicodedata.category(chr(cp)).startswith("L")
            and cmap[cp] not in conf_set
            and cmap[cp] not in lat_set
        ]
    )
    nonlatin_host_gns = dedup(cyr_grk_conf_gns + cyr_grk_other_gns)
    host_gns = dedup(ascii_host_gns + nonlatin_host_gns)
    auth_gns = dedup(host_gns + [gn["."], gn["@"], gn[":"]])

    print(
        f"    Chars: host={len(host_gns)} (nonlatin={len(nonlatin_host_gns)}, "
        f"confusable={len(cyr_grk_conf_gns)}, other_cyr_grk={len(cyr_grk_other_gns)}), path={len(path_gns)}"
    )

    print("2/6 Creating outline variants, seamless pills, and COLRv0/CPALv0 tables...")
    bold_cmap = bold.getBestCmap()
    reg_to_bold: dict[str, str] = {}
    for cp, rgn in cmap.items():
        if cp in bold_cmap and rgn not in reg_to_bold:
            reg_to_bold[rgn] = bold_cmap[cp]

    pill_cache: dict[int, str] = {}
    colr_layers: dict[str, list[LayerRecord]] = {}
    created_variants: set[str] = set()

    def make_variant(
        base_gn: str,
        suffix: str,
        weight: str = "reg",
        ink_idx: int | None = None,
        bg_idx: int | None = None,
    ) -> str:
        name = f"{base_gn}.{suffix}"
        if name in created_variants:
            return name
        created_variants.add(name)
        src_font = bold if weight == "bold" else reg
        src_gn = reg_to_bold.get(base_gn, base_gn) if weight == "bold" else base_gn
        adv = copy_decomposed_glyph(src_font, src_gn, reg, name)
        if ink_idx is not None:
            layers: list[LayerRecord] = []
            if bg_idx is not None:
                pill_gn = ensure_pill_glyph(reg, pill_cache, adv, pill_ymin, pill_ymax)
                layers.append(LayerRecord(pill_gn, bg_idx))
            layers.append(LayerRecord(name, ink_idx))
            colr_layers[name] = layers
        return name

    # Protocol variants
    proto_ok_chars = list("hHtTpPsS:/")
    proto_http_chars = list("hHtTpP:/")
    scheme_ok_src = dedup([gn[c] for c in proto_ok_chars])
    scheme_ok_dst = [make_variant(bg, "proto_ok", "reg", ink_idx=0) for bg in scheme_ok_src]
    scheme_http_src = dedup([gn[c] for c in proto_http_chars])
    scheme_http_dst = [make_variant(bg, "proto_http", "bold", ink_idx=6, bg_idx=7) for bg in scheme_http_src]
    # Extra bold glyphs for [NO-TLS] ss01 badge
    for c in "NOTLS-[]":
        make_variant(gn[c], "proto_http", "bold", ink_idx=6, bg_idx=7)

    # Path variants
    path_dst = [make_variant(bg, "path", "reg", ink_idx=0) for bg in path_gns]

    # Authority / userinfo / TLD / sub / root / danger variants
    auth_all = [make_variant(bg, "auth", "reg") for bg in auth_gns]
    uinfo_all = [make_variant(bg, "uinfo", "reg") for bg in auth_gns]
    danger_from_uinfo = [make_variant(bg, "danger", "bold", ink_idx=4, bg_idx=5) for bg in auth_gns]

    # Host + dot variants
    host_and_dot = dedup(host_gns + [gn["."]])
    for bg in host_and_dot:
        make_variant(bg, "sub", "reg", ink_idx=1)
        make_variant(bg, "root", "bold", ink_idx=2, bg_idx=3)
        make_variant(bg, "danger", "bold", ink_idx=4, bg_idx=5)
        make_variant(bg, "tld", "reg")
    for bg in host_gns:
        make_variant(bg, "tld_end", "reg")

    # Extra danger glyphs for ss01 badges ([SPOOF], [IDN], [IP], [HOMO]) and space
    for c in "SPOFIDNHM[] ":
        make_variant(gn[c], "danger", "bold", ink_idx=4, bg_idx=5)

    # Punycode start marker glyphs (x, X)
    make_variant(gn["x"], "puny_start", "bold", ink_idx=4, bg_idx=5)
    make_variant(gn["X"], "puny_start", "bold", ink_idx=4, bg_idx=5)

    # IPv4 state glyphs
    for bg in digits_gns:
        for ip_s in ("ip1", "ip2", "ip3", "ip4"):
            make_variant(bg, ip_s, "reg")
        make_variant(bg, "ip_start", "bold", ink_idx=4, bg_idx=5)
    for ip_s in ("ip1", "ip2", "ip3"):
        make_variant(gn["."], ip_s, "reg")

    # Mixed-script propagation markers (preserve .sub vs .root for non-nonlatin restoration!)
    nonlatin_set = set(nonlatin_host_gns)
    prop_src: list[str] = []
    prop_al: list[str] = []
    prop_ar: list[str] = []
    prop_back_src: list[str] = []
    prop_back_dst: list[str] = []

    prop_bases = dedup(nonlatin_host_gns + digits_gns + [gn["-"], gn["_"], gn["."]])
    for bg in prop_bases:
        for role in ("sub", "root"):
            base_role_gn = f"{bg}.{role}"
            al_gn = make_variant(bg, f"{role}_al", "reg")
            ar_gn = make_variant(bg, f"{role}_ar", "reg")
            prop_src.append(base_role_gn)
            prop_al.append(al_gn)
            prop_ar.append(ar_gn)
            target = f"{bg}.danger" if bg in nonlatin_set else base_role_gn
            prop_back_src.extend([al_gn, ar_gn])
            prop_back_dst.extend([target, target])

    # Isolated Cyrillic/Greek confusable markers
    conf_cand = [make_variant(bg, "conf_only", "reg") for bg in cyr_grk_conf_gns]
    conf_danger = [f"{bg}.danger" for bg in cyr_grk_conf_gns]

    # Non-latin homograph start markers (for ss01 [HOMO] badge)
    nonlatin_homo_start = [make_variant(bg, "homo_start", "bold", ink_idx=4, bg_idx=5) for bg in nonlatin_host_gns]
    nonlatin_danger = [f"{bg}.danger" for bg in nonlatin_host_gns]

    # Invisible / Trojan Source control characters -> visible solid crimson [!] badge
    invis_name = "invis_alert"
    excl_bold = reg_to_bold[gn["!"]]
    excl_adv, _ = bold["hmtx"].metrics[excl_bold]
    pad = int(round(0.22 * upm))
    badge_adv = excl_adv + pad * 2
    copy_decomposed_glyph(bold, excl_bold, reg, invis_name, shift_x=pad, override_advance=badge_adv)
    invis_pill = ensure_pill_glyph(reg, pill_cache, badge_adv, pill_ymin, pill_ymax)
    colr_layers[invis_name] = [
        LayerRecord(invis_pill, 9),
        LayerRecord(invis_name, 8),
    ]
    # Map all invisible control codepoints in every Unicode cmap subtable
    for tbl in reg["cmap"].tables:
        if tbl.isUnicode():
            if tbl.format == 4:
                for cp in INVISIBLE_CODEPOINTS:
                    if cp <= 0xFFFF:
                        tbl.cmap[cp] = invis_name
            elif tbl.format == 12:
                for cp in INVISIBLE_CODEPOINTS:
                    tbl.cmap[cp] = invis_name

    # Attach CPAL v0
    cpal = newTable("CPAL")
    cpal.version = 0
    cpal.numPaletteEntries = len(PALETTE_HEX)
    cpal.palettes = [[hex_to_color(h) for h in PALETTE_HEX]]
    reg["CPAL"] = cpal

    # Attach COLR v0 (remove any existing COLR just in case)
    colr = newTable("COLR")
    colr.version = 0
    colr.ColorLayers = colr_layers
    reg["COLR"] = colr

    # Prepare parallel FEA context
    path_set = set(path_gns)
    auth_pathable = [bg for bg in auth_gns if bg in path_set]
    ip_123 = [f"{bg}.{s}" for bg in digits_gns for s in ("ip1", "ip2", "ip3")] + [
        f"{gn['.']}.{s}" for s in ("ip1", "ip2", "ip3")
    ]
    auth_from_ip123 = [f"{bg}.auth" for bg in digits_gns for _ in ("ip1", "ip2", "ip3")] + [
        f"{gn['.']}.auth" for _ in ("ip1", "ip2", "ip3")
    ]
    ip_all = ip_123 + [f"{bg}.ip4" for bg in digits_gns]
    auth_from_ip = auth_from_ip123 + [f"{bg}.auth" for bg in digits_gns]
    danger_from_ip = [f"{bg}.danger" for bg in digits_gns for _ in ("ip1", "ip2", "ip3")] + [
        f"{gn['.']}.danger" for _ in ("ip1", "ip2", "ip3")
    ] + [f"{bg}.danger" for bg in digits_gns]
    root_from_ip = [f"{bg}.root" for bg in digits_gns for _ in ("ip1", "ip2", "ip3")] + [
        f"{gn['.']}.root" for _ in ("ip1", "ip2", "ip3")
    ] + [f"{bg}.root" for bg in digits_gns]

    host_sub_or_root = [f"{bg}.sub" for bg in host_gns] + [f"{bg}.root" for bg in host_gns]
    host_danger_from_sr = [f"{bg}.danger" for bg in host_gns] + [f"{bg}.danger" for bg in host_gns]

    url_preceder = dedup(
        [gn[c] for c in "=&/?#.@"] + ascii_letters_gns + digits_gns
    )
    path_start_src = [gn["/"], gn["?"], gn["#"]]
    path_start_dst = [f"{x}.path" for x in path_start_src]

    ctx = {
        "gn": gn,
        "url_preceder": url_preceder,
        "auth_src": auth_gns,
        "auth_all": auth_all,
        "uinfo_all": uinfo_all,
        "path_start_src": path_start_src,
        "path_start_dst": path_start_dst,
        "path_src": path_gns,
        "path_dst": path_dst,
        "path_all": path_dst,
        "auth_pathable": [f"{bg}.auth" for bg in auth_pathable],
        "path_from_auth": [f"{bg}.path" for bg in auth_pathable],
        "digit_auth": [f"{bg}.auth" for bg in digits_gns],
        "digit_ip1": [f"{bg}.ip1" for bg in digits_gns],
        "digit_ip2": [f"{bg}.ip2" for bg in digits_gns],
        "digit_ip3": [f"{bg}.ip3" for bg in digits_gns],
        "digit_ip4": [f"{bg}.ip4" for bg in digits_gns],
        "digit_ip_start": [f"{bg}.ip_start" for bg in digits_gns],
        "ip_123": ip_123,
        "auth_from_ip123": auth_from_ip123,
        "ip_all": ip_all,
        "auth_from_ip": auth_from_ip,
        "danger_from_ip": danger_from_ip,
        "root_from_ip": root_from_ip,
        "host_auth": [f"{bg}.auth" for bg in host_gns],
        "host_and_dot_auth": [f"{bg}.auth" for bg in host_and_dot],
        "host_and_dot_tld": [f"{bg}.tld" for bg in host_and_dot],
        "host_tld": [f"{bg}.tld" for bg in host_gns],
        "host_tld_end": [f"{bg}.tld_end" for bg in host_gns],
        "host_tld_all": [f"{bg}.tld" for bg in host_gns] + [f"{bg}.tld_end" for bg in host_gns],
        "host_root_from_auth": [f"{bg}.root" for bg in host_gns],
        "host_root": [f"{bg}.root" for bg in host_gns],
        "host_and_dot_sub": [f"{bg}.sub" for bg in host_and_dot],
        "host_root_from_tld": [f"{bg}.root" for bg in host_gns] + [f"{bg}.root" for bg in host_gns],
        "host_sub_or_root": host_sub_or_root,
        "host_danger_from_sr": host_danger_from_sr,
        "host_danger": [f"{bg}.danger" for bg in host_gns],
        "puny_trigger": [f"{gn['/']}.proto_ok", f"{gn['/']}.proto_http", f"{gn['@']}.uinfo", f"{gn['.']}.sub", f"{gn['.']}.root"],
        "puny_x_src": [f"{gn['x']}.sub", f"{gn['X']}.sub", f"{gn['x']}.root", f"{gn['X']}.root"],
        "puny_x_dst": [f"{gn['x']}.puny_start", f"{gn['X']}.puny_start", f"{gn['x']}.puny_start", f"{gn['X']}.puny_start"],
        "ascii_letter_sr": [f"{bg}.sub" for bg in ascii_letters_gns] + [f"{bg}.root" for bg in ascii_letters_gns],
        "prop_src": prop_src,
        "prop_al": prop_al,
        "prop_ar": prop_ar,
        "prop_al_all": dedup(prop_al),
        "prop_ar_all": dedup(prop_ar),
        "prop_back_src": prop_back_src,
        "prop_back_dst": prop_back_dst,
        "cyr_grk_other": cyr_grk_other_gns,
        "cyr_grk_conf": cyr_grk_conf_gns,
        "conf_cand": conf_cand,
        "conf_danger": conf_danger,
        "nonlatin_base_list": nonlatin_host_gns,
        "nonlatin_danger": nonlatin_danger,
        "nonlatin_homo_start": nonlatin_homo_start,
        "nonlatin_danger_all": dedup(nonlatin_danger + nonlatin_homo_start),
        "danger_from_uinfo": danger_from_uinfo,
        "scheme_ok_src": scheme_ok_src,
        "scheme_ok_dst": scheme_ok_dst,
        "scheme_http_src": scheme_http_src,
        "scheme_http_dst": scheme_http_dst,
    }

    # Sync glyph order across TTFont, glyf table, and reverse lookup dict
    full_order = list(reg.getGlyphOrder())
    reg.setGlyphOrder(full_order)
    reg["glyf"].glyphOrder = full_order
    # Ensure post format 2.0 so glyph names are preserved for HarfBuzz debugging/tests
    reg["post"].formatType = 2.0
    reg["post"].extraNames = []
    reg["post"].mapping = {}

    print("3/6 Compiling OpenType GSUB feature pipeline...")
    fea_code = build_fea(ctx)
    fea_out = ROOT / "build.fea"
    fea_out.write_text(fea_code, encoding="utf-8")
    addOpenTypeFeaturesFromString(reg, fea_code)

    print("4/6 Updating font metadata (name table)...")
    update_name_table(reg)

    # Clear legacy post glyph names for smaller file size, keep post format 2 only if needed;
    # keeping format 2 helps debugging with HarfBuzz & uharfbuzz!
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    ttf_path = DIST_DIR / "PhishGuardSans.ttf"
    woff2_path = DIST_DIR / "PhishGuardSans.woff2"
    ofl_dst = DIST_DIR / "OFL.txt"

    print("5/6 Saving TTF and WOFF2...")
    reg.save(str(ttf_path))

    woff2_font = TTFont(str(ttf_path))
    woff2_font.flavor = "woff2"
    woff2_font.save(str(woff2_path))
    shutil.copyfile(OFL_SRC, ofl_dst)

    print("6/6 Verifying compiled table stats...")
    check = TTFont(str(ttf_path))
    ttf_bytes = ttf_path.stat().st_size
    woff2_bytes = woff2_path.stat().st_size
    num_glyphs = check["maxp"].numGlyphs
    gsub_bytes = len(check.getTableData("GSUB"))
    lookup_count = len(check["GSUB"].table.LookupList.Lookup)
    colr_count = len(check["COLR"].ColorLayers)

    print("\n=== PhishGuard Sans Build Complete ===")
    print(f"  TTF size:        {ttf_bytes:>10,} bytes ({ttf_bytes / 1024:.1f} KB)")
    print(f"  WOFF2 size:      {woff2_bytes:>10,} bytes ({woff2_bytes / 1024:.1f} KB)")
    print(f"  Total glyphs:    {num_glyphs:>10,}")
    print(f"  GSUB size:       {gsub_bytes:>10,} bytes ({lookup_count} lookups)")
    print(f"  COLRv0 glyphs:   {colr_count:>10,}")
    print(f"  CPALv0 colors:   {len(PALETTE_HEX):>10,}")
    print(f"  Outputs:         {ttf_path}, {woff2_path}, {ofl_dst}")


if __name__ == "__main__":
    build_font()
