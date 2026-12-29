#!/usr/bin/env python3
"""Compile PhishGuard Sans (TTF + WOFF2): an offline, zero-JS anti-phishing OpenType font.

Uses pure GSUB + COLRv0/CPALv0 tables derived from Inter (SIL OFL 1.1) to:
  - Spotlight the true registrable root domain (eTLD+1), incl. multi-part eTLDs (.com.vn, .co.uk, ...)
  - Dim deceptive subdomains and URL path/port/query segments
  - Flag userinfo spoofing (https://google.com@evil.xyz)
  - Flag punycode IDN labels (xn--...)
  - Flag Cyrillic/Greek homographs (both mixed-script single-run and isolated confusable runs)
  - Flag accented Latin letters, IPA look-alikes and symbols inside a host (IDN labels typed as Unicode)
  - Flag percent-encoded host obfuscation (%2e/%2E label separators, %XX in hosts)
  - Flag raw IPv4 (incl. integer / hex / short) and IPv6 ([...]) hosts (whitelisting 127.0.0.1 and [::1]), and insecure http:// schemes
  - Flag Vietnamese brand names and government words outside their official domains, bait words and link
    shorteners in amber (src/brands.json)
  - Mark weaker warning signs in the root domain (cheap endings, long numbers, free hosting) in yellow
  - Provide badges in Vietnamese (ss02), a dark palette, and detection of domains without https:// (ss03)
  - Draw I, l and 0 with distinct shapes inside hosts
  - Reveal invisible / Trojan Source Bidi control characters as visible crimson [!] badges
  - Provide optional ss01 diagnostic badges ([SPOOF], [IDN], [IP], [HOMO], [NO-TLS], [BRAND?], [GOV?], [LURE?], [SHORT])
"""

from __future__ import annotations

import itertools
import json
import shutil
import unicodedata
from pathlib import Path

from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.cu2quPen import Cu2QuPen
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
BRANDS = json.loads((ROOT / "src" / "brands.json").read_text(encoding="utf-8"))

# Color palette (CPAL v0)
PALETTE_HEX = [
    "#64748b",  # 0: slate-500 — https:// and :port/path
    "#64748b",  # 1: slate-500 — faded deceptive subdomains (4.8:1 on white)
    "#1e3a8a",  # 2: blue-900 — bold root domain ink
    "#dbeafe",  # 3: blue-100 — root domain pill background
    "#b91c1c",  # 4: red-700 — bold phishing threat ink
    "#fee2e2",  # 5: red-100 — phishing threat pill background
    "#b45309",  # 6: amber-700 — bold insecure http:// ink
    "#fef3c7",  # 7: amber-100 — insecure http:// pill background
    "#ffffff",  # 8: white — Trojan Source badge ink
    "#dc2626",  # 9: red-600 — Trojan Source solid pill background
    "#fef08a",  # 10: yellow-200 — "check this" pill background (navy ink)
]

# Same entries for dark backgrounds (CSS: font-palette: dark)
PALETTE_DARK_HEX = [
    "#94a3b8", "#8b9bb0", "#dbeafe", "#1e40af", "#fecaca", "#7f1d1d", "#fde68a", "#78350f", "#ffffff", "#dc2626", "#5b5410",
]

# Badge texts: ss01 (short, English) and ss02 (Vietnamese)
BADGES = {
    "ss01": {"spoof": "SPOOF", "idn": "IDN", "homo": "HOMO", "ip": "IP", "http": "NO-TLS",
             "brand": "BRAND?", "gov": "GOV?", "lure": "LURE?", "short": "SHORT", "care": "CHECK"},
    "ss02": {"spoof": "GIẢ MẠO", "idn": "CHỮ LẠ", "homo": "CHỮ LẠ", "ip": "SỐ IP", "http": "KHÔNG BẢO MẬT",
             "brand": "NHÁI?", "gov": "GIẢ CƠ QUAN?", "lure": "MỒI NHỬ?", "short": "LINK RÚT GỌN", "care": "CẨN THẬN"},
}

# ss03: endings that turn a bare "name.tld" into a domain. Country codes that double as Vietnamese
# syllables (.so, .in, .me, .co) are left out: people skip the space after a full stop.
BARE_TLDS = (
    "vn com net org info biz top xyz vip cc club site online shop store website app dev io link click live "
    "icu cyou sbs cfd bond space asia pro fun win bet tk ml ga cf gq pw ly ltd vin buzz homes autos digital"
).split()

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
    # Vietnam (every *.vn rule in the ICANN section of the Public Suffix List, 2026-12)
    "ac.vn", "ad.vn", "ai.vn", "ap.vn", "biz.vn", "com.vn",
    "edu.vn", "gov.vn", "health.vn", "id.vn", "info.vn", "int.vn",
    "io.vn", "name.vn", "net.vn", "on.vn", "org.vn", "pro.vn",
    # Vietnam: provinces and cities
    "angiang.vn", "bacgiang.vn", "backan.vn", "baclieu.vn", "bacninh.vn", "baria-vungtau.vn",
    "bentre.vn", "binhdinh.vn", "binhduong.vn", "binhphuoc.vn", "binhthuan.vn", "camau.vn",
    "cantho.vn", "caobang.vn", "daklak.vn", "daknong.vn", "danang.vn", "dienbien.vn",
    "dongnai.vn", "dongthap.vn", "gialai.vn", "hagiang.vn", "haiduong.vn", "haiphong.vn",
    "hanam.vn", "hanoi.vn", "hatinh.vn", "haugiang.vn", "hoabinh.vn", "hue.vn",
    "hungyen.vn", "khanhhoa.vn", "kiengiang.vn", "kontum.vn", "laichau.vn", "lamdong.vn",
    "langson.vn", "laocai.vn", "longan.vn", "namdinh.vn", "nghean.vn", "ninhbinh.vn",
    "ninhthuan.vn", "phutho.vn", "phuyen.vn", "quangbinh.vn", "quangnam.vn", "quangngai.vn",
    "quangninh.vn", "quangtri.vn", "soctrang.vn", "sonla.vn", "tayninh.vn", "thaibinh.vn",
    "thainguyen.vn", "thanhhoa.vn", "thanhphohochiminh.vn", "thuathienhue.vn", "tiengiang.vn", "travinh.vn",
    "tuyenquang.vn", "vinhlong.vn", "vinhphuc.vn", "yenbai.vn",
    # Global
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "org.au", "net.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.sg", "org.sg", "gov.sg",
    "com.br", "co.kr", "com.tw", "com.hk", "com.cn",
    "co.in", "co.id", "co.th", "com.my", "com.ph",
    "co.nz", "co.za", "com.tr", "com.mx",
    # Free hosting: anyone can register a name under these (private section of the Public Suffix List)
    "vercel.app", "vercel.dev", "vercel.run", "now.sh", "netlify.app", "pages.dev",
    "workers.dev", "r2.dev", "trycloudflare.com", "github.io", "gitlab.io", "web.app",
    "firebaseapp.com", "blogspot.com", "herokuapp.com", "onrender.com", "fly.dev", "deno.dev",
    "up.railway.app", "replit.app", "repl.co", "surge.sh", "ngrok.io", "ngrok.app",
    "ngrok-free.app", "ngrok-free.dev", "duckdns.org", "azurewebsites.net", "pythonanywhere.com", "streamlit.app",
    "hf.space", "wixsite.com", "webflow.io", "framer.app", "framer.website", "square.site",
    "myshopify.com", "carrd.co", "notion.site", "gitbook.io", "my.canva.site", "figma.site",
    "lovable.app", "bolt.host", "base44.app", "softr.app", "typedream.app", "bubbleapps.io",
    "csb.app", "manus.space", "weebly.com", "wordpress.com",
    "amplifyapp.com", "ondigitalocean.app", "craftum.io", "godaddysites.com", "serv00.net", "azurestaticapps.net",
    "glitch.me", "wixstudio.com", "weeblysite.com", "000webhostapp.com", "edgeone.app", "amplify.app", "rehost.page",
    "temporary.site", "ddns.net",
]

PATH_CHARS_STR = (
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
    "-_.~:/?#[]@!$&'()*+,;=%"
)

# Punctuation inside an authority (https://<here>/...). Browsers accept all of it before an "@",
# and HOST_* also inside the host itself: "bank.vn,x.evil.xyz" is a host that belongs to evil.xyz.
# Trailing punctuation ("https://a.com, ...") is prose again, see lk_ux_revert.
HOST_PUNCT_CHARS = "!$&*+,;=%~"  # part of the host whenever more host text follows
HOST_QUOTE_CHARS = "'\"()`{}"  # only between two letters/digits, so fetch('https://a.com').then() stays clean
USERINFO_ONLY_CHARS = "<>[]^|"  # never valid in a host
# Visual stand-ins inside brand names ("rn" for "m" is handled in brand_spellings)
LOOKALIKES = {"o": "0", "l": "1iI", "i": "1lL", "e": "3", "a": "4", "s": "5", "g": "9q", "t": "7", "z": "2", "b": "8"}
CYR_GRK_AS_LATIN = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ӏ": "l",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
}
# Inter's disambiguation alternates (ss02), used wherever a host is drawn
DISTINCT_SHAPES = {"I": "I.1", "l": "l.ss02", "0": "zero.slash"}

UNICODE_QUOTE_CHARS = "\u00ab\u00bb\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u2039\u203a"

# Browsers normalize these to "." before resolving the host (UTS #46). Inter has no glyph for them.
IDEOGRAPHIC_DOTS = (0x3002, 0xFF0E, 0xFF61)
# Slash look-alikes missing from Inter, drawn with its U+2044 fraction slash.
SLASH_LOOKALIKES = (0x2215, 0x29F8)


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
    cps.update(range(0x0250, 0x02B0))  # IPA Extensions (Latin look-alikes such as U+0261)
    cps.update(range(0x1E00, 0x1F00))  # Latin Extended Additional (Vietnamese tones)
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
    subsetter.populate(unicodes=unicodes, glyphs=list(DISTINCT_SHAPES.values()))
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


def alias_glyph(font: TTFont, base_name: str, dst_name: str) -> None:
    """Add dst_name as a composite that points at base_name."""
    glyf = font["glyf"]
    if glyf[base_name].numberOfContours == 0:
        glyf[dst_name] = TTGlyphPen(None).glyph()
    else:
        pen = TTGlyphPen({base_name: None})
        pen.addComponent(base_name, (1, 0, 0, 1, 0, 0))
        glyf[dst_name] = pen.glyph()
    font["hmtx"].metrics[dst_name] = font["hmtx"].metrics[base_name]
    order = font.getGlyphOrder()
    if dst_name not in order:
        order.append(dst_name)
    font.setGlyphOrder(order)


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


def add_ideographic_dots(font: TTFont, upm: int) -> list[str]:
    """Draw U+3002, U+FF0E and U+FF61 so they shape together with the rest of the URL."""
    names: list[str] = []
    k = 0.5523  # cubic circle constant

    def circle(pen, cx: float, cy: float, rad: float, clockwise: bool) -> None:
        d = -1 if clockwise else 1
        pen.moveTo((cx + rad, cy))
        pen.curveTo((cx + rad, cy + d * k * rad), (cx + k * rad, cy + d * rad), (cx, cy + d * rad))
        pen.curveTo((cx - k * rad, cy + d * rad), (cx - rad, cy + d * k * rad), (cx - rad, cy))
        pen.curveTo((cx - rad, cy - d * k * rad), (cx - k * rad, cy - d * rad), (cx, cy - d * rad))
        pen.curveTo((cx + k * rad, cy - d * rad), (cx + rad, cy - d * k * rad), (cx + rad, cy))
        pen.closePath()

    for cp in IDEOGRAPHIC_DOTS:
        name = f"uni{cp:04X}"
        adv = upm // 2 if cp == 0xFF61 else upm
        tt_pen = TTGlyphPen(None)
        pen = Cu2QuPen(tt_pen, max_err=1.0, reverse_direction=False)
        rad = 0.07 * upm if cp == 0xFF0E else 0.13 * upm
        cx = 0.22 * upm
        circle(pen, cx, rad, rad, clockwise=True)
        if cp != 0xFF0E:
            circle(pen, cx, rad, rad * 0.62, clockwise=False)
        font["glyf"][name] = tt_pen.glyph()
        font["hmtx"].metrics[name] = (adv, int(round(cx - rad)))
        order = font.getGlyphOrder()
        if name not in order:
            order.append(name)
            font.setGlyphOrder(order)
        for tbl in font["cmap"].tables:
            if tbl.isUnicode() and tbl.format in (4, 12):
                tbl.cmap[cp] = name
        names.append(name)
    return names


def update_name_table(font: TTFont) -> None:
    name_tbl = font["name"]
    records = {
        0: "Copyright 2020 The Inter Project Authors (SIL OFL 1.1). Modified as PhishGuard Sans.",
        1: "PhishGuard Sans",
        2: "Regular",
        3: "PhishGuard Sans v0.500",
        4: "PhishGuard Sans Regular",
        5: "Version 0.500",
        6: "PhishGuardSans-Regular",
        10: (
            "Anti-phishing OpenType font using pure GSUB + COLRv0/CPALv0 tables. "
            "Spotlights registrable root domains (eTLD+1), dims subdomains, flags "
            "userinfo (@), punycode (xn--), Unicode homographs, raw IPv4, "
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


def base_letter(ch: str) -> str | None:
    """Latin letter that an accented or Cyrillic/Greek character stands in for (ạ -> a, đ -> d, а -> a)."""
    low = ch.lower()
    if low in CYR_GRK_AS_LATIN:
        return CYR_GRK_AS_LATIN[low]
    special = {"đ": "d", "ı": "i", "ɡ": "g", "ł": "l", "ø": "o", "ƀ": "b", "ɑ": "a"}
    if low in special:
        return special[low]
    dec = unicodedata.normalize("NFD", low)
    return dec[0] if len(dec) > 1 and "a" <= dec[0] <= "z" else None


def brand_spellings(token: str) -> list[str]:
    """The token itself plus every way to write its m's as "rn"."""
    return ["".join(p) for p in itertools.product(*[("m", "rn") if c == "m" else (c,) for c in token])]


def misspellings(token: str) -> list[str]:
    """The token with one letter added or replaced ("*" = any letter, digit or hyphen) or dropped."""
    n = len(token)
    out = [token[:i] + "*" + token[i:] for i in range(1, n)]
    out += [token[:i] + "*" + token[i + 1:] for i in range(1, n - 1)]
    out += [token[:i] + token[i + 1:] for i in range(1, n - 1)]
    return dedup(out)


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
    cls("MARK_SRC", ctx["mark_src"])
    cls("MARK_DST", ctx["mark_dst"])
    cls("UINFO_ALL", ctx["uinfo_all"])
    cls("UINFO_FROM_AUTH", ctx["uinfo_from_auth"])
    cls("UX_SRC", ctx["ux_src"])
    cls("UX_ALL", ctx["ux_all"])
    cls("UINFO_FROM_UX", ctx["uinfo_from_ux"])
    cls("PUNCT_UX", ctx["punct_ux"])
    cls("PUNCT_AUTH", ctx["punct_auth"])
    cls("QUOTE_UX", ctx["quote_ux"])
    cls("QUOTE_AUTH", ctx["quote_auth"])
    cls("CORE_AUTH", ctx["core_auth"])
    cls("DOT_AUTH", ctx["dot_auth"])
    cls("DOT_TRAIL", ctx["dot_trail"])
    cls("DOT_TLD", ctx["dot_tld"])
    cls("DOT_ROOT", ctx["dot_root"])
    cls("PATH_START_SRC", ctx["path_start_src"])
    cls("PATH_START_DST", ctx["path_start_dst"])
    cls("PATH_SRC", ctx["path_src"])
    cls("PATH_DST", ctx["path_dst"])
    cls("PATH_ALL", ctx["path_all"])
    cls("AUTH_PATHABLE", ctx["auth_pathable"])
    cls("PATH_FROM_AUTH", ctx["path_from_auth"])

    # Official domains, shorteners and brand names
    for name in ("ASCII_ROOT", "ASCII_SUB", "OFF", "OSUB", "SHORT", "SHORT_START", "BRANDABLE", "BRAND_FROM",
                 "BRAND_START_FROM", "GOV_START_FROM", "LURE_START_FROM", "ROOT_GOES_ON", "HOST_GOES_ON",
                 "WORD_END", "WORD_LETTER", "LABEL_CHAR", "CARE", "CARE_START", "CARE_DIGIT", "CARE_EDGE",
                 "ANY_BRAND"):
        cls(name, ctx[name.lower()])

    # Bare domains
    for name in ("BARE_CHAR", "BARE_AUTH", "ASCII_AUTH", "ASCII_BASE", "DIGIT_BASE"):
        cls(name, ctx[name.lower()])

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

    # Other numeric hosts (integer, hex, short)
    cls("DIGIT_NUM", ctx["digit_num"])
    cls("HEX_AUTH", ctx["hex_auth"])
    cls("HEX_NUM", ctx["hex_num"])
    cls("NUM_ALL", ctx["num_all"])
    cls("AUTH_FROM_NUM", ctx["auth_from_num"])
    cls("DANGER_FROM_NUM", ctx["danger_from_num"])
    cls("HOST_AND_DOT_DANGER", ctx["host_and_dot_danger"])
    cls("DIGIT_DANGER", ctx["digit_danger"])

    # Host / eTLD classes
    cls("HOST_AUTH", ctx["host_auth"])
    cls("HOST_AND_DOT_AUTH", ctx["host_and_dot_auth"])
    cls("HOST_AND_DOT_TLD", ctx["host_and_dot_tld"])
    cls("HOST_TLD", ctx["host_tld"])
    cls("HOST_TLD_END", ctx["host_tld_end"])
    cls("HOST_TLD_ALL", ctx["host_tld_all"])
    cls("HOST_ROOT_FROM_AUTH", ctx["host_root_from_auth"])
    cls("HOST_AND_DOT_SUB", ctx["host_and_dot_sub"])
    cls("HOST_ROOT_FROM_TLD", ctx["host_root_from_tld"])
    cls("HOST_SUB_OR_ROOT", ctx["host_sub_or_root"])
    cls("HOST_DANGER_FROM_SR", ctx["host_danger_from_sr"])
    cls("HOST_DANGER", ctx["host_danger"])

    # Punycode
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

    # IDN characters: accented Latin, IPA, symbols, ideographic dots
    cls("IDN_DANGER", ctx["idn_danger"])
    cls("IDN_START", ctx["idn_start"])
    cls("IDOT", ctx["idots"])
    cls("IDOT_DANGER", [f"{x}.danger" for x in ctx["idots"]])
    cls("BASE_ANY", ctx["base_any"])
    cls("IDN_DANGER_ALL", ctx["idn_danger_all"])

    # Homograph start marker (for ss01)
    cls("NONLATIN_DANGER", ctx["nonlatin_danger"])
    cls("NONLATIN_HOMO_START", ctx["nonlatin_homo_start"])
    cls("NONLATIN_DANGER_ALL", ctx["nonlatin_danger_all"])

    # Finalize userinfo
    cls("DANGER_FROM_UINFO", ctx["danger_from_uinfo"])

    # %2e / %2E percent-encoded dot classes
    cls("PDOT_FROM_AUTH", ctx["pdot_from_auth"])
    cls("PDOT_AUTH", ctx["pdot_auth"])
    cls("PDOT_ROOT", ctx["pdot_root"])
    cls("PDOT_DANGER_DST", ctx["pdot_danger_dst"])
    cls("HEX_SR", ctx["hex_sr"])

    # IPv6 classes
    cls("IPV6_BODY_SRC", ctx["ipv6_body_src"])
    cls("IPV6_BODY", ctx["ipv6_body"])
    cls("IPV6_ALL", ctx["ipv6_all"])
    cls("IPV6_ROOT_DST", ctx["ipv6_root_dst"])
    cls("IPV6_DANGER_DST", ctx["ipv6_danger_dst"])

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
    add("lookup lk_h_to_http_end {")
    add(f"    sub {g['/']} by {g['/']}.http_end;")
    add("} lk_h_to_http_end;")
    add("")
    add("lookup lk_h_to_pdot_auth {")
    add("    sub @PDOT_FROM_AUTH by @PDOT_AUTH;")
    add("} lk_h_to_pdot_auth;")
    add("")
    add("lookup lk_h_to_pct_start {")
    add(f"    sub [{g['%']}.sub {g['%']}.root] by {g['%']}.pct_start;")
    add("} lk_h_to_pct_start;")
    add("")
    add("lookup lk_h_v6_to_root {")
    add("    sub @IPV6_ALL by @IPV6_ROOT_DST;")
    add("} lk_h_v6_to_root;")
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
        f"{sl}' lookup lk_h_to_http_end;"
    )
    add("} lk_scheme;")
    add("")

    # 2. Mark authority (host + optional userinfo + optional :port)
    add("lookup lk_mark_auth useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.http_end @AUTH_ALL @UX_ALL] @MARK_SRC' by @MARK_DST;")
    add(f"    sub [{sl}.proto_ok {sl}.http_end @AUTH_ALL @UX_ALL] @UX_SRC' by @UX_ALL;")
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
    add("    rsub @AUTH_ALL' @UINFO_ALL by @UINFO_FROM_AUTH;")
    add("    rsub @UX_ALL' @UINFO_ALL by @UINFO_FROM_UX;")
    add("} lk_uinfo_back;")
    add("")

    # 3a. Detect bracketed IPv6 literal hosts ([2001:db8::1], [::1]) before lk_ux_revert strips [ and ]
    bl, br = g["["], g["]"]
    pct, d2, e_lo, e_hi = g["%"], g["2"], g["e"], g["E"]
    add("lookup lk_ipv6_open useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.http_end {at_uinfo}] {bl}.ux' by {bl}.v6;")
    add("} lk_ipv6_open;")
    add("")
    add("lookup lk_ipv6_body useExtension {")
    add(f"    sub [{bl}.v6 @IPV6_BODY] @IPV6_BODY_SRC' by @IPV6_BODY;")
    add(f"    sub @IPV6_BODY {br}.ux' by {br}.v6;")
    add("} lk_ipv6_body;")
    add("")
    add("lookup lk_ipv6_unclosed_fwd useExtension {")
    add(f"    ignore sub [{bl}.v6 @IPV6_BODY]' [@IPV6_BODY {br}.v6];")
    add(f"    sub [{bl}.v6 @IPV6_BODY]' by [{bl}.ux @IPV6_BODY_SRC];")
    add("} lk_ipv6_unclosed_fwd;")
    add("")
    add("lookup lk_ipv6_invalid_tail useExtension {")
    add(f"    rsub {br}.v6' @HOST_AND_DOT_AUTH by {br}.ux;")
    add("} lk_ipv6_invalid_tail;")
    add("")
    add("lookup lk_ipv6_revert_bwd useExtension {")
    add(f"    rsub [{bl}.v6 @IPV6_BODY]' [{bl}.ux @IPV6_BODY_SRC {br}.ux] by [{bl}.ux @IPV6_BODY_SRC];")
    add("} lk_ipv6_revert_bwd;")
    add("")

    # 3b. No "@" follows. Punctuation with more host text behind it belongs to the host...
    add("lookup lk_punct_in_host useExtension {")
    add("    rsub @PUNCT_UX' [@CORE_AUTH @PUNCT_AUTH] by @PUNCT_AUTH;")
    add("    rsub @PUNCT_UX' @DOT_AUTH @CORE_AUTH by @PUNCT_AUTH;")
    add("} lk_punct_in_host;")
    add("")
    add("lookup lk_quote_in_host useExtension {")
    add("    rsub @CORE_AUTH @QUOTE_UX' @CORE_AUTH by @QUOTE_AUTH;")
    add("} lk_quote_in_host;")
    add("")
    # ...anything else ends the URL: restore it and all that follows to plain text.
    add("lookup lk_ux_revert {")
    add("    sub @UX_ALL by @UX_SRC;")
    add("} lk_ux_revert;")
    add("")
    add("lookup lk_tail_revert useExtension {")
    add("    sub [@UX_SRC @AUTH_SRC] @AUTH_ALL' by @AUTH_SRC;")
    add("} lk_tail_revert;")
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
    add(f"    sub [@AUTH_ALL @UINFO_ALL @PATH_ALL {br}.v6] @PATH_START_SRC' by @PATH_START_DST;")
    add("} lk_mark_path_start;")
    add("")
    add("lookup lk_mark_path_fwd useExtension {")
    add("    sub @PATH_ALL @PATH_SRC' by @PATH_DST;")
    add("} lk_mark_path_fwd;")
    add("")
    # Finalize confirmed IPv6 literals (whitelist [::1], flag everything else as [IP])
    add("lookup lk_ipv6_whitelist_localhost useExtension {")
    add(
        f"    sub {bl}.v6' lookup lk_h_v6_to_root "
        f"{col}.v6' lookup lk_h_v6_to_root "
        f"{col}.v6' lookup lk_h_v6_to_root "
        f"{g['1']}.v6' lookup lk_h_v6_to_root "
        f"{br}.v6' lookup lk_h_v6_to_root;"
    )
    add("} lk_ipv6_whitelist_localhost;")
    add("")
    add("lookup lk_ipv6_finalize {")
    add(f"    sub {bl}.v6 by {bl}.v6_start;")
    add(f"    sub @IPV6_BODY by @IPV6_DANGER_DST;")
    add(f"    sub {br}.v6 by {br}.danger;")
    add("} lk_ipv6_finalize;")
    add("")

    # 5a. Bare domains without a scheme (feature ss03): find a known ending, then walk back over the host
    period, at_sign = g["."], g["@"]
    add("lookup lk_bare_end useExtension {")
    add(f"    ignore sub @BARE_CHAR' [@BARE_CHAR {at_sign}];")
    add(f"    ignore sub @BARE_CHAR' {period} @BARE_CHAR;")
    for tld in sorted(BARE_TLDS, key=lambda x: (-len(x), x)):
        *head, last = tld
        body = " ".join(f"[{g[c]} {g[c.upper()]}]" for c in head)
        add(f"    sub @BARE_CHAR {period} {body} [{g[last]} {g[last.upper()]}]' by [{g[last]}.auth {g[last.upper()]}.auth];")
    add("} lk_bare_end;")
    add("")
    add("lookup lk_bare_back useExtension {")
    add("    rsub @BARE_CHAR' @AUTH_ALL by @BARE_AUTH;")
    add(f"    rsub @BARE_CHAR {period}' @AUTH_ALL by {period}.auth;")
    add("} lk_bare_back;")
    add("")
    # user@example.com is an address, not a link
    add("lookup lk_bare_email useExtension {")
    add(f"    sub [{at_sign} @OSUB] @ASCII_AUTH' by @OSUB;")
    add("} lk_bare_email;")
    add("lookup lk_bare_email_restore {")
    add("    sub @OSUB by @ASCII_BASE;")
    add("} lk_bare_email_restore;")
    add("")
    add("lookup lk_bare_path_start useExtension {")
    add("    sub @AUTH_ALL @PATH_START_SRC' by @PATH_START_DST;")
    add(f"    sub @AUTH_ALL {col}' @DIGIT_BASE by {col_path};")
    add("} lk_bare_path_start;")
    add("")
    add("lookup lk_bare_path_fwd useExtension {")
    add("    sub @PATH_ALL @PATH_SRC' by @PATH_DST;")
    add("} lk_bare_path_fwd;")
    add("")

    # 5b. Trailing dots ("https://evil.xyz./x", end of a sentence) are not part of the TLD
    add("lookup lk_trailing_dot useExtension {")
    add("    ignore sub @DOT_AUTH' @HOST_AND_DOT_AUTH;")
    add("    sub @DOT_AUTH' by @DOT_TRAIL;")
    add("} lk_trailing_dot;")
    add("")
    add("lookup lk_trailing_dot_back useExtension {")
    add("    rsub @DOT_AUTH' @DOT_TRAIL by @DOT_TRAIL;")
    add("} lk_trailing_dot_back;")
    add("")

    # 5c. Treat percent-encoded dot (%2e / %2E) as a label separator & flag it
    add("lookup lk_pct_dot_auth useExtension {")
    add(
        f"    sub {pct}.auth' lookup lk_h_to_pdot_auth "
        f"{d2}.auth' lookup lk_h_to_pdot_auth "
        f"[{e_lo}.auth {e_hi}.auth]' lookup lk_h_to_pdot_auth;"
    )
    add("} lk_pct_dot_auth;")
    add("")

    # 6. Detect candidate IPv4 host (4 dot-separated digit octets)
    dot_auth = f"{g['.']}.auth"
    dot_ip1, dot_ip2, dot_ip3 = f"{g['.']}.ip1", f"{g['.']}.ip2", f"{g['.']}.ip3"
    add("lookup lk_ipv4_forward useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.http_end {at_uinfo} @DIGIT_IP1] @DIGIT_AUTH' by @DIGIT_IP1;")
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
    add(f"    sub [{sl}.proto_ok {sl}.http_end {at_uinfo}] @DIGIT_IP1' by @DIGIT_IP_START;")
    add("} lk_ipv4_mark_start;")
    add("")
    add("lookup lk_ipv4_to_danger {")
    add("    sub @IP_ALL by @DANGER_FROM_IP;")
    add("} lk_ipv4_to_danger;")
    add("")

    # 7b. Browsers parse any host whose last label is a number as IPv4: 3107316997, 0xb9dc6504, 192.168
    label_start = f"[{sl}.proto_ok {sl}.http_end {at_uinfo} @DOT_AUTH]"
    x, X = g["x"], g["X"]
    add("lookup lk_num_fwd useExtension {")
    add(f"    sub {label_start} @DIGIT_AUTH' by @DIGIT_NUM;")
    add(f"    sub {label_start} {g['0']}.num [{x}.auth {X}.auth]' by [{x}.hexn {X}.hexn];")
    add("    sub @DIGIT_NUM @DIGIT_AUTH' by @DIGIT_NUM;")
    add(f"    sub [{x}.hexn {X}.hexn @HEX_NUM] @HEX_AUTH' by @HEX_NUM;")
    add("} lk_num_fwd;")
    add("")
    add("lookup lk_num_revert useExtension {")
    add("    rsub @NUM_ALL' @HOST_AND_DOT_AUTH by @AUTH_FROM_NUM;")
    add("} lk_num_revert;")
    add("")
    add("lookup lk_num_spread useExtension {")
    add("    rsub @HOST_AND_DOT_AUTH' [@NUM_ALL @HOST_AND_DOT_DANGER] by @HOST_AND_DOT_DANGER;")
    add("} lk_num_spread;")
    add("")
    add("lookup lk_num_to_danger {")
    add("    sub @NUM_ALL by @DANGER_FROM_NUM;")
    add("} lk_num_to_danger;")
    add("")
    add("lookup lk_num_mark_start useExtension {")
    add(f"    sub [{sl}.proto_ok {sl}.http_end {at_uinfo}] @DIGIT_DANGER' by @DIGIT_IP_START;")
    add("} lk_num_mark_start;")
    add("")

    # 8. Mark rightmost label as TLD
    add("lookup lk_mark_tld_end useExtension {")
    add("    ignore sub @HOST_AUTH' [@HOST_AND_DOT_AUTH @PDOT_AUTH];")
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
        *labels, tld = parts
        seq: list[str] = ["@DOT_AUTH"]
        for label in labels:
            for ch in label:
                pair = " ".join(dedup([f"{g[ch.lower()]}.auth", f"{g[ch.upper()]}.auth"]))
                seq.append(f"[{pair}]' lookup lk_h_auth_to_tld")
            seq.append("@DOT_AUTH' lookup lk_h_auth_to_tld")
        for idx, ch in enumerate(tld):
            suf = "tld_end" if idx == len(tld) - 1 else "tld"
            seq.append(f"[{g[ch.lower()]}.{suf} {g[ch.upper()]}.{suf}]")
        add(f"    sub {' '.join(seq)};")
    add("} lk_multipart_etld;")
    add("")

    # 10. Mark root domain label (eTLD+1) and dim remaining subdomains
    add("lookup lk_mark_root_dot useExtension {")
    add("    rsub @DOT_AUTH' @HOST_TLD_ALL by @DOT_ROOT;")
    add(f"    rsub [{e_lo}.pdot_auth {e_hi}.pdot_auth]' @HOST_TLD_ALL by [{e_lo}.pdot_root {e_hi}.pdot_root];")
    add("} lk_mark_root_dot;")
    add("")
    add("lookup lk_spread_pdot_root useExtension {")
    add(
        f"    rsub [{pct}.pdot_auth {d2}.pdot_auth]' "
        f"[{d2}.pdot_root {e_lo}.pdot_root {e_hi}.pdot_root] "
        f"by [{pct}.pdot_root {d2}.pdot_root];"
    )
    add("} lk_spread_pdot_root;")
    add("")
    add("lookup lk_spread_root useExtension {")
    add(f"    rsub @HOST_AUTH' [@DOT_ROOT {pct}.pdot_root @HOST_ROOT_FROM_AUTH] by @HOST_ROOT_FROM_AUTH;")
    add("} lk_spread_root;")
    add("")
    add("lookup lk_tld_to_root {")
    add("    sub @HOST_TLD_ALL by @HOST_ROOT_FROM_TLD;")
    add("    sub @DOT_TLD by @DOT_ROOT;")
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
    x_any = f"[{x_lo}.sub {x_hi}.sub {x_lo}.root {x_hi}.root]'"
    n_any = f"[{n_lo}.sub {n_hi}.sub {n_lo}.root {n_hi}.root]'"
    add(f"    ignore sub @LABEL_CHAR {x_any} {n_any} [{hy}.sub {hy}.root]' [{hy}.sub {hy}.root]';")
    add(
        f"    sub "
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
    # Defined AFTER lk_punycode_fwd so LookupList indices execute after punycode propagation!
    add("lookup lk_pdot_finalize {")
    add("    sub @PDOT_ROOT by @PDOT_DANGER_DST;")
    add("    sub @PDOT_AUTH by @PDOT_DANGER_DST;")
    add("} lk_pdot_finalize;")
    add("")
    add("lookup lk_pct_hex_host useExtension {")
    add(
        f"    sub [{pct}.sub {pct}.root]' lookup lk_h_to_pct_start "
        f"@HEX_SR' lookup lk_h_sr_to_danger "
        f"@HEX_SR' lookup lk_h_sr_to_danger;"
    )
    add("} lk_pct_hex_host;")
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

    # 12b. Brand names. Hosts under an official domain are taken out first (.off / .osub), then every brand
    # name left in the host turns amber.
    def ci(ch: str, *suffixes: str) -> str:
        return "[" + " ".join(dedup([f"{g[c]}.{x}" for c in (ch.lower(), ch.upper()) for x in suffixes])) + "]"

    def exact_domain(domain: str, dst: str, any_owner: bool = False) -> list[str]:
        """Rules that mark the last glyph of a root domain; a backward pass spreads the mark."""
        *head, last = domain
        before = " ".join(ci(c, "root") for c in head)
        target = f"{ci(last, 'root')}'"
        rule = f"    sub {before} {target} by {ci(last, dst)};"
        return [rule] if any_owner else [f"    ignore sub @ROOT_GOES_ON {before} {target};", rule]

    official = [d["domain"] for b in BRANDS["brands"] for d in b["domains"]]
    official += [d["domain"] for d in BRANDS["authorities"]["domains"]]
    add("lookup lk_official useExtension {")
    add("    ignore sub @ASCII_ROOT' @HOST_GOES_ON;")
    for entry in BRANDS["official_suffixes"]:
        lines.extend(exact_domain("." + entry["suffix"], "off", any_owner=True))
    # Longest first: the "ignore" rule of vnpay.vn must not stop vivnpay.vn
    exact = [(domain, "off") for domain in official] + [(domain, "short") for domain in BRANDS["shorteners"]]
    for domain, state in sorted(exact, key=lambda x: (-len(x[0]), x[0])):
        lines.extend(exact_domain(domain, state))
    add("} lk_official;")
    add("")
    add("lookup lk_official_back useExtension {")
    add("    rsub @ASCII_ROOT' @OFF by @OFF;")
    add("    rsub @ASCII_SUB' [@OFF @OSUB] by @OSUB;")
    add("    rsub @ASCII_ROOT' @SHORT by @SHORT;")
    add("} lk_official_back;")
    add("")
    add("lookup lk_h_to_brand {")
    add("    sub @BRANDABLE by @BRAND_FROM;")
    add("} lk_h_to_brand;")
    for kind in ("brand", "gov", "lure"):
        add(f"lookup lk_h_{kind}_start {{")
        add(f"    sub @BRANDABLE by @{kind.upper()}_START_FROM;")
        add(f"}} lk_h_{kind}_start;")
    add("")
    for letter, glyphs in ctx["letter_plain"].items():
        cls(f"P_{letter}", glyphs)
        cls(f"L_{letter}", ctx["letter_loose"][letter])
        cls(f"F_{letter}", ctx["letter_first"][letter])
    rules: list[tuple[str, str, str, str]] = []  # spelling, match, badge, letters that cancel it
    for brand in BRANDS["brands"]:
        for token in brand["tokens"]:
            for spelling in brand_spellings(token):
                rules.append((spelling, brand["match"], "brand", brand.get("not_before", "")))
            if len(token) >= 10:
                rules += [(x, "any", "brand", "") for x in misspellings(token)]
    rules += [(token, "any", "gov", "") for token in BRANDS["authorities"]["tokens"]]
    rules += [(token, "any", "lure", "") for token in BRANDS["lures"]["tokens"]]
    # Longest first; exact spellings before misspellings of the same length
    rules.sort(key=lambda x: (-len(x[0]), "*" in x[0], x[0]))
    add("lookup lk_brand useExtension {")
    for word, match, badge, stop in rules:
        kind = "L" if len(word) >= 4 else "P"  # look-alikes in 3-letter names would match too much
        seq = [
            "@BRANDABLE" if c == "*" else f"@{kind}_{c}" if c.isalpha() else f"[{g[c]}.sub {g[c]}.root]"
            for c in word
        ]
        if kind == "L":
            seq[0] = f"@F_{word[0]}"  # a digit never starts a name, or 2410 would read as "zalo"
        plain = " ".join(f"{x}'" for x in seq)
        action = " ".join(f"{x}' lookup lk_h_{badge}_start" if n == 0 else f"{x}' lookup lk_h_to_brand"
                          for n, x in enumerate(seq))
        for c in stop:
            add(f"    ignore sub {plain} @P_{c};")
        if match == "edge":
            add(f"    sub {action} @WORD_END;")
        if match in ("word", "end"):
            add(f"    ignore sub {plain} @WORD_LETTER;")
        if match in ("word", "edge", "start"):
            add(f"    ignore sub @WORD_LETTER {plain};")
        add(f"    sub {action};")
    add("} lk_brand;")
    add("")
    # 12c. "Check this" tier: cheap endings, long numbers, odd "vn" and a few words in the root domain. The hosts
    # above are still .off here, so official and widely known sites are never touched.
    care = BRANDS["care"]
    add("lookup lk_known useExtension {")
    add("    ignore sub @ASCII_ROOT' @HOST_GOES_ON;")
    for domain in sorted(care["known_sites"] + ["127.0.0.1"], key=lambda x: (-len(x), x)):
        lines.extend(exact_domain(domain, "off"))
    add("} lk_known;")
    add("")
    add("lookup lk_known_back useExtension {")
    add("    rsub @ASCII_ROOT' @OFF by @OFF;")
    add("} lk_known_back;")
    add("")
    add("lookup lk_h_to_care {")
    add("    sub @ASCII_ROOT by @CARE;")
    add("} lk_h_to_care;")
    add("")
    add("lookup lk_h_care_skip {")  # changes nothing; it only moves past the matched digits
    add("    sub @CARE_DIGIT by @CARE_DIGIT;")
    add("} lk_h_care_skip;")
    add("")
    add("lookup lk_care_seed useExtension {")
    seed = "lookup lk_h_to_care"
    v, n = ci("v", "root"), ci("n", "root")
    digits = "@CARE_DIGIT"
    for number in care["plain_numbers"]:  # office365, 247sports
        plain = [f"{g[c]}.root'" for c in number]
        add(f"    ignore sub {digits} {' '.join(plain)};")
        add(f"    ignore sub {' '.join(plain)} {digits};")
        add(f"    sub {plain[0]} lookup lk_h_care_skip {' '.join(plain[1:])};")
    add(f"    sub {digits}' {seed} {digits}' {seed} {digits}' {seed};")
    for pair in care["betting_pairs"]:
        add(f"    sub {g[pair[0]]}.root' {seed} {g[pair[1]]}.root' {seed};")
    # vn next to a digit (baovn24, 88vn), or as a word of its own (vn-cm, shop-vn)
    add(f"    sub {v}' {seed} {n}' {seed} {digits};")
    add(f"    sub {digits} {v}' {seed} {n}' {seed};")
    add(f"    ignore sub @WORD_LETTER {v}' {n}' @CARE_EDGE;")
    add(f"    sub {v}' {seed} {n}' {seed} @CARE_EDGE;")
    for word in sorted(care["words"], key=lambda x: (-len(x), x)):
        add("    sub " + " ".join(f"{ci(c, 'root')}' {seed}" for c in word) + ";")
    add("} lk_care_seed;")
    add("")
    add("lookup lk_care_fwd useExtension {")
    add("    sub @CARE @ASCII_ROOT' by @CARE;")
    add("} lk_care_fwd;")
    add("")
    # Popular .vn names with numbers are nearly all genuine (thethao247.vn, f88.vn): take the mark back
    add("lookup lk_care_vn useExtension {")
    dot_c, v_c, n_c = f"{g['.']}.care", ci("v", "care"), ci("n", "care")
    add(f"    ignore sub {dot_c} {v_c} {n_c}' [@CARE @HOST_GOES_ON];")
    add(f"    sub {dot_c} {v_c} {n_c}' by [{g['n']}.root {g['N']}.root];")
    add("} lk_care_vn;")
    add("")
    add("lookup lk_care_vn_back useExtension {")
    add("    rsub @CARE' @ASCII_ROOT by @ASCII_ROOT;")
    add("} lk_care_vn_back;")
    add("")
    add("lookup lk_care_tld useExtension {")
    add("    ignore sub @ASCII_ROOT' @HOST_GOES_ON;")
    # Free hosting: everyone can publish there, so the name in front proves nothing
    hosting = [x for x in MULTI_PART_ETLDS[MULTI_PART_ETLDS.index("vercel.app"):] if x not in care["paid_hosting"]]
    for tld in sorted(care["endings"] + hosting, key=lambda x: (-len(x), x)):
        *head, last = "." + tld
        add(f"    sub {' '.join(ci(c, 'root') for c in head)} {ci(last, 'root')}' by [{g[last]}.care {g[last.upper()]}.care];")
    add("} lk_care_tld;")
    add("")
    add("lookup lk_care_back useExtension {")
    add("    rsub @ASCII_ROOT' @CARE by @CARE;")
    add("} lk_care_back;")
    add("")
    add("lookup lk_care_start useExtension {")
    add(f"    ignore sub [@CARE @CARE_START @ANY_BRAND @HOST_DANGER {at_uinfo}] @CARE';")
    add("    sub @CARE' by @CARE_START;")
    add("} lk_care_start;")
    add("")
    add("lookup lk_official_restore {")
    add("    sub @OFF by @ASCII_ROOT;")
    add("    sub @OSUB by @ASCII_SUB;")
    add("} lk_official_restore;")
    add("")
    add("lookup lk_short_start useExtension {")
    add("    ignore sub [@SHORT @SHORT_START] @SHORT';")
    add("    sub @SHORT' by @SHORT_START;")
    add("} lk_short_start;")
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
    # Chromium shapes U+3002 / U+FF61 inside a Latin URL as a run of their own (CJK script), so no rule
    # can connect the two halves of the host. Flag a dot that is alone in its run; in CJK prose it has
    # neighbours (.notdef, before font fallback) and stays plain.
    add("lookup lk_lone_dot useExtension {")
    add("    ignore sub @BASE_ANY @IDOT';")
    add("    ignore sub @IDOT' @BASE_ANY;")
    add("    sub @IDOT' by @IDOT_DANGER;")
    add("} lk_lone_dot;")
    add("")
    add("lookup lk_idn_start useExtension {")
    add("    ignore sub @IDN_DANGER_ALL @IDN_DANGER';")
    add("    sub @IDN_DANGER' by @IDN_START;")
    add("} lk_idn_start;")
    add("")

    # Attach lookups in strict order inside feature calt
    calt_lookups = [
        "lk_scheme",
        "lk_mark_auth",
        "lk_uinfo_mark_at",
        "lk_uinfo_back",
        "lk_ipv6_open",
        "lk_ipv6_body",
        "lk_ipv6_unclosed_fwd",
        "lk_ipv6_invalid_tail",
        "lk_ipv6_revert_bwd",
        "lk_punct_in_host",
        "lk_quote_in_host",
        "lk_ux_revert",
        "lk_tail_revert",
        "lk_strip_port_colon",
        "lk_strip_port_rest",
        "lk_mark_path_start",
        "lk_mark_path_fwd",
        "lk_ipv6_whitelist_localhost",
        "lk_ipv6_finalize",
        "lk_trailing_dot",
        "lk_trailing_dot_back",
        "lk_pct_dot_auth",
        "lk_ipv4_forward",
        "lk_ipv4_incomplete_fwd",
        "lk_ipv4_revert_bwd",
        "lk_ipv4_whitelist_localhost",
        "lk_ipv4_mark_start",
        "lk_ipv4_to_danger",
        "lk_num_fwd",
        "lk_num_revert",
        "lk_num_spread",
        "lk_num_to_danger",
        "lk_num_mark_start",
        "lk_mark_tld_end",
        "lk_spread_tld",
        "lk_multipart_etld",
        "lk_mark_root_dot",
        "lk_spread_pdot_root",
        "lk_spread_root",
        "lk_tld_to_root",
        "lk_sub_finalize",
        "lk_punycode_start",
        "lk_punycode_fwd",
        "lk_pdot_finalize",
        "lk_pct_hex_host",
        "lk_homo_mixed_fwd",
        "lk_homo_mixed_bwd",
        "lk_homo_mixed_finalize",
        "lk_official",
        "lk_official_back",
        "lk_brand",
        "lk_known",
        "lk_known_back",
        "lk_care_seed",
        "lk_care_fwd",
        "lk_care_vn",
        "lk_care_vn_back",
        "lk_care_tld",
        "lk_care_back",
        "lk_care_start",
        "lk_official_restore",
        "lk_short_start",
        "lk_homo_iso_mark",
        "lk_homo_iso_fwd",
        "lk_homo_iso_bwd",
        "lk_homo_iso_danger",
        "lk_homo_start",
        "lk_lone_dot",
        "lk_idn_start",
        "lk_uinfo_to_danger",
    ]
    add("feature calt {")
    for lk in calt_lookups:
        add(f"    lookup {lk};")
    add("} calt;")
    add("")

    # Bare domains: these lookups sit in the middle of the pipeline and run only when ss03 is on
    add("feature ss03 {")
    for lk in ("lk_bare_end", "lk_bare_back", "lk_bare_email", "lk_bare_email_restore", "lk_bare_path_start",
               "lk_bare_path_fwd"):
        add(f"    lookup {lk};")
    add("} ss03;")
    add("")

    # Optional badges: ss01 (English) and ss02 (Vietnamese)
    # Every trigger glyph is consumed to its final non-start glyph so enabling ss01 + ss02 never duplicates badges.
    for feature, texts in BADGES.items():
        def badge(kind: str, state: str) -> str:
            return " ".join(f"{g[c]}.{state}" for c in f"[{texts[kind]}]")

        add(f"feature {feature} {{")
        add(f"    sub {g['@']}.uinfo_start by {g['@']}.danger {badge('spoof', 'danger')};")
        add(f"    sub {g['%']}.pct_start by {badge('spoof', 'danger')} {g['%']}.danger;")
        for ch in "xX":
            add(f"    sub {g[ch]}.puny_start by {badge('idn', 'danger')} {g[ch]}.danger;")
        for ch in "0123456789":
            add(f"    sub {g[ch]}.ip_start by {badge('ip', 'danger')} {g[ch]}.danger;")
        add(f"    sub {g['[']}.v6_start by {badge('ip', 'danger')} {g['[']}.danger;")
        for hg in ctx["nonlatin_base_list"]:
            add(f"    sub {hg}.homo_start by {badge('homo', 'danger')} {hg}.danger;")
        for ig in ctx["idn_base_list"]:
            add(f"    sub {ig}.idn_start by {badge('idn', 'danger')} {ig}.danger;")
        for bg in ctx["brand_bases"]:
            for kind in ("brand", "gov", "lure"):
                add(f"    sub {bg}.{kind}_start by {badge(kind, 'brand')} {bg}.brand;")
        for bg in ctx["ascii_bases"]:
            add(f"    sub {bg}.short_start by {badge('short', 'short')} {bg}.short;")
        for bg in ctx["ascii_bases"]:
            add(f"    sub {bg}.care_start by {badge('care', 'care')} {bg}.care;")
        add(f"    sub {sl}.http_end by {sl}.proto_http {badge('http', 'proto_http')};")
        add(f"}} {feature};")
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
    idot_gns = add_ideographic_dots(reg, upm)
    add_ideographic_dots(bold, upm)
    cmap = reg.getBestCmap()
    for tbl in reg["cmap"].tables:
        if tbl.isUnicode() and tbl.format in (4, 12):
            for cp in SLASH_LOOKALIKES:
                tbl.cmap[cp] = cmap[0x2044]
    cmap = reg.getBestCmap()
    gn: dict[str, str] = {}
    for ch in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~:/?#[]@!$&'()*+,;=% \"<>^`{|}":
        gn[ch] = cmap[ord(ch)]

    badge_chars = {
        state: sorted({c for texts in BADGES.values() for k, text in texts.items() if k in kinds for c in f"[{text}]"})
        for state, kinds in {
            "danger": ("spoof", "idn", "homo", "ip"), "proto_http": ("http",),
            "brand": ("brand", "gov", "lure"), "short": ("short",), "care": ("care",),
        }.items()
    }
    for chars in badge_chars.values():
        for ch in chars:
            gn.setdefault(ch, cmap[ord(ch)])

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
    hx_punct_gns = [gn[c] for c in HOST_PUNCT_CHARS]
    hx_quote_gns = [gn[c] for c in HOST_QUOTE_CHARS]
    uinfo_only_gns = [gn[c] for c in USERINFO_ONLY_CHARS]

    # Non-ASCII, non-Cyrillic/Greek characters: always red inside a host
    taken = set(ascii_host_gns + nonlatin_host_gns + hx_punct_gns + hx_quote_gns + uinfo_only_gns + idot_gns)
    taken.update(gn.values())
    latext_gns: list[str] = []
    symbol_gns: list[str] = []
    symbol_quote_gns: list[str] = []
    for cp in sorted(cmap):
        name, cat = cmap[cp], unicodedata.category(chr(cp))
        if cp < 0xA0 or name in taken or cat[0] in "ZCM" or cp in INVISIBLE_CODEPOINTS:
            continue
        taken.add(name)
        if cat[0] == "L":
            latext_gns.append(name)
        elif chr(cp) in UNICODE_QUOTE_CHARS:
            symbol_quote_gns.append(name)
        else:
            symbol_gns.append(name)
    idn_gns = latext_gns + symbol_gns + symbol_quote_gns
    idn_set = set(idn_gns)

    punct_gns = hx_punct_gns + symbol_gns
    quote_gns = hx_quote_gns + symbol_quote_gns
    ux_gns = punct_gns + quote_gns + uinfo_only_gns
    core_gns = dedup(ascii_host_gns + nonlatin_host_gns + latext_gns)  # letters and digits
    host_gns = core_gns + punct_gns + quote_gns
    plain_host_gns = [bg for bg in host_gns if bg not in idn_set]  # have .sub / .root variants
    dot_gns = [gn["."]] + idot_gns
    auth_src_gns = core_gns + dot_gns + [gn["@"], gn[":"]]
    auth_gns = host_gns + dot_gns + [gn["@"], gn[":"]]

    print(
        f"    Chars: host={len(host_gns)} (nonlatin={len(nonlatin_host_gns)}, "
        f"confusable={len(cyr_grk_conf_gns)}, other_cyr_grk={len(cyr_grk_other_gns)}, idn={len(idn_gns)}), path={len(path_gns)}"
    )

    print("2/6 Creating outline variants, seamless pills, and COLRv0/CPALv0 tables...")
    bold_cmap = bold.getBestCmap()
    reg_to_bold: dict[str, str] = {}
    for cp, rgn in cmap.items():
        if cp in bold_cmap and rgn not in reg_to_bold:
            reg_to_bold[rgn] = bold_cmap[cp]

    base_any = list(reg.getGlyphOrder())  # every glyph before variants are added, incl. .notdef
    pill_cache: dict[int, str] = {}
    colr_layers: dict[str, list[LayerRecord]] = {}
    created_variants: set[str] = set()
    bold_outline: dict[str, str] = {}
    distinct = {gn[c]: alt for c, alt in DISTINCT_SHAPES.items()}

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
        if ink_idx is not None and suffix not in ("proto_ok", "proto_http", "path"):
            base_gn = distinct.get(base_gn, base_gn)
        # One outline per weight; every other variant is a composite of it, which keeps the font small
        if weight != "bold":
            alias_glyph(reg, base_gn, name)
        elif base_gn in bold_outline:
            alias_glyph(reg, bold_outline[base_gn], name)
        else:
            copy_decomposed_glyph(bold, reg_to_bold.get(base_gn, base_gn), reg, name)
            bold_outline[base_gn] = name
        adv = reg["hmtx"].metrics[name][0]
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
    # Single-consume http:// end glyph & bold glyphs for [NO-TLS] / [KHÔNG BẢO MẬT] badge
    make_variant(gn["/"], "http_end", "bold", ink_idx=6, bg_idx=7)
    for c in badge_chars["proto_http"]:
        make_variant(gn[c], "proto_http", "bold", ink_idx=6, bg_idx=7)

    # Path variants
    path_dst = [make_variant(bg, "path", "reg", ink_idx=0) for bg in path_gns]

    # Authority / userinfo / TLD / sub / root / danger variants
    auth_all = [make_variant(bg, "auth", "reg") for bg in auth_gns]
    ux_all = [make_variant(bg, "ux", "reg") for bg in ux_gns]
    uinfo_gns = dedup(auth_gns + ux_gns)
    uinfo_all = [make_variant(bg, "uinfo", "reg") for bg in uinfo_gns]
    danger_from_uinfo = [make_variant(bg, "danger", "bold", ink_idx=4, bg_idx=5) for bg in uinfo_gns]

    # Host + dot variants
    host_and_dot = host_gns + dot_gns
    red_set = idn_set | set(idot_gns)
    for bg in host_and_dot:
        if bg not in red_set:
            make_variant(bg, "sub", "reg", ink_idx=1)
            make_variant(bg, "root", "bold", ink_idx=2, bg_idx=3)
        make_variant(bg, "danger", "bold", ink_idx=4, bg_idx=5)
        make_variant(bg, "tld", "reg")

    def sub_of(bg: str) -> str:
        return f"{bg}.danger" if bg in red_set else f"{bg}.sub"

    def root_of(bg: str) -> str:
        return f"{bg}.danger" if bg in red_set else f"{bg}.root"

    for bg in host_gns:
        make_variant(bg, "tld_end", "reg")

    for c in badge_chars["danger"]:
        make_variant(gn[c], "danger", "bold", ink_idx=4, bg_idx=5)

    # Punycode start marker glyphs (x, X) & single-consume userinfo / %2e / IPv6 start glyphs
    make_variant(gn["x"], "puny_start", "bold", ink_idx=4, bg_idx=5)
    make_variant(gn["X"], "puny_start", "bold", ink_idx=4, bg_idx=5)
    make_variant(gn["@"], "uinfo_start", "bold", ink_idx=4, bg_idx=5)
    make_variant(gn["%"], "pct_start", "bold", ink_idx=4, bg_idx=5)

    # %2e / %2E percent-encoded dot state glyphs
    pdot_bases = [gn["%"], gn["2"], gn["e"], gn["E"]]
    for bg in pdot_bases:
        make_variant(bg, "pdot_auth", "reg")
        make_variant(bg, "pdot_root", "reg")

    # IPv6 literal state glyphs ([...], whitelisting [::1])
    v6_body_bases = dedup(digits_gns + [gn[c] for c in "abcdefABCDEF:."])
    v6_all_bases = dedup([gn["["]] + v6_body_bases + [gn["]"]])
    for bg in v6_all_bases:
        make_variant(bg, "v6", "reg")
        make_variant(bg, "root", "bold", ink_idx=2, bg_idx=3)
        make_variant(bg, "danger", "bold", ink_idx=4, bg_idx=5)
    make_variant(gn["["], "v6_start", "bold", ink_idx=4, bg_idx=5)

    # IPv4 state glyphs
    for bg in digits_gns:
        for ip_s in ("ip1", "ip2", "ip3", "ip4"):
            make_variant(bg, ip_s, "reg")
        make_variant(bg, "ip_start", "bold", ink_idx=4, bg_idx=5)
        make_variant(bg, "num", "reg")
    for ip_s in ("ip1", "ip2", "ip3"):
        make_variant(gn["."], ip_s, "reg")
    hex_gns = digits_gns + [gn[c] for c in "abcdefABCDEF"]
    for bg in hex_gns + [gn["x"], gn["X"]]:
        make_variant(bg, "hexn", "reg")
    num_pairs = [(bg, "num") for bg in digits_gns] + [(bg, "hexn") for bg in hex_gns + [gn["x"], gn["X"]]]

    # IDN start markers (for ss01 [IDN] badge)
    idn_red_gns = idn_gns + idot_gns
    idn_start = [make_variant(bg, "idn_start", "bold", ink_idx=4, bg_idx=5) for bg in idn_red_gns]
    idn_danger = [f"{bg}.danger" for bg in idn_red_gns]

    # Official-domain states and amber brand / shortener glyphs
    ascii_bases = ascii_host_gns + [gn["."]]
    brand_bases = ascii_letters_gns + digits_gns + [gn["-"]]
    for bg in ascii_bases:
        make_variant(bg, "off", "reg")
        make_variant(bg, "osub", "reg")
    for bg in dedup(ascii_bases + [gn[c] for c in badge_chars["short"]]):
        make_variant(bg, "short", "bold", ink_idx=6, bg_idx=7)
    for bg in dedup(brand_bases + [gn[c] for c in badge_chars["brand"]]):
        make_variant(bg, "brand", "bold", ink_idx=6, bg_idx=7)
    for bg in brand_bases:
        for kind in ("brand", "gov", "lure"):
            make_variant(bg, f"{kind}_start", "bold", ink_idx=6, bg_idx=7)
    for bg in ascii_bases:
        make_variant(bg, "short_start", "bold", ink_idx=6, bg_idx=7)
        make_variant(bg, "care_start", "bold", ink_idx=2, bg_idx=10)
    for bg in dedup(ascii_bases + [gn[c] for c in badge_chars["care"]]):
        make_variant(bg, "care", "bold", ink_idx=2, bg_idx=10)

    # Every glyph that can stand for a letter of a brand name
    red_as_latin: dict[str, list[str]] = {}
    for cp in sorted(cmap):
        letter = base_letter(chr(cp)) if cp >= 0x80 else None
        if letter and cmap[cp] in (idn_set | set(nonlatin_host_gns)):
            red_as_latin.setdefault(letter, []).append(f"{cmap[cp]}.danger")
    letter_plain: dict[str, list[str]] = {}
    letter_loose: dict[str, list[str]] = {}
    letter_first: dict[str, list[str]] = {}
    for c in "abcdefghijklmnopqrstuvwxyz":
        def roles(chars: str) -> list[str]:
            return [f"{gn[x]}.{role}" for x in chars for role in ("sub", "root")]
        letter_plain[c] = dedup(roles(c + c.upper()) + red_as_latin.get(c, []))
        no_digits = "".join(x for x in LOOKALIKES.get(c, "") if x.isalpha())
        letter_first[c] = dedup(roles(c + c.upper() + no_digits) + red_as_latin.get(c, []))
        letter_loose[c] = dedup(roles(c + c.upper() + LOOKALIKES.get(c, "")) + red_as_latin.get(c, []))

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

    # Attach CPAL v1 (light and dark palettes)
    cpal = newTable("CPAL")
    cpal.version = 1
    cpal.numPaletteEntries = len(PALETTE_HEX)
    cpal.palettes = [[hex_to_color(h) for h in pal] for pal in (PALETTE_HEX, PALETTE_DARK_HEX)]
    cpal.paletteTypes = [1, 2]  # usable with light / dark backgrounds
    cpal.paletteLabels = [cpal.NO_NAME_ID] * 2
    cpal.paletteEntryLabels = [cpal.NO_NAME_ID] * len(PALETTE_HEX)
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

    host_sub_or_root = [f"{bg}.sub" for bg in plain_host_gns] + [f"{bg}.root" for bg in plain_host_gns]
    host_danger_from_sr = [f"{bg}.danger" for bg in plain_host_gns] * 2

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
        "mark_src": auth_src_gns,
        "mark_dst": [f"{bg}.auth" for bg in auth_src_gns],
        "uinfo_from_auth": [f"{bg}.uinfo" for bg in auth_gns],
        "ux_src": ux_gns,
        "ux_all": ux_all,
        "uinfo_from_ux": [f"{bg}.uinfo" for bg in ux_gns],
        "punct_ux": [f"{bg}.ux" for bg in punct_gns],
        "punct_auth": [f"{bg}.auth" for bg in punct_gns],
        "quote_ux": [f"{bg}.ux" for bg in quote_gns],
        "quote_auth": [f"{bg}.auth" for bg in quote_gns],
        "core_auth": [f"{bg}.auth" for bg in core_gns],
        "dot_auth": [f"{bg}.auth" for bg in dot_gns],
        "dot_trail": [f"{gn['.']}.path"] + idot_gns,
        "dot_tld": [f"{bg}.tld" for bg in dot_gns],
        "dot_root": [root_of(bg) for bg in dot_gns],
        "digit_num": [f"{bg}.num" for bg in digits_gns],
        "digit_danger": [f"{bg}.danger" for bg in digits_gns],
        "hex_auth": [f"{bg}.auth" for bg in hex_gns],
        "hex_num": [f"{bg}.hexn" for bg in hex_gns],
        "num_all": [f"{bg}.{st}" for bg, st in num_pairs],
        "auth_from_num": [f"{bg}.auth" for bg, _ in num_pairs],
        "danger_from_num": [f"{bg}.danger" for bg, _ in num_pairs],
        "host_and_dot_danger": [f"{bg}.danger" for bg in host_and_dot],
        "idn_base_list": idn_red_gns,
        "idots": idot_gns,
        "ascii_bases": ascii_bases,
        "brand_bases": brand_bases,
        "letter_plain": letter_plain,
        "letter_loose": letter_loose,
        "letter_first": letter_first,
        "ascii_root": [f"{bg}.root" for bg in ascii_bases],
        "ascii_sub": [f"{bg}.sub" for bg in ascii_bases],
        "off": [f"{bg}.off" for bg in ascii_bases],
        "osub": [f"{bg}.osub" for bg in ascii_bases],
        "short": [f"{bg}.short" for bg in ascii_bases],
        "short_start": [f"{bg}.short_start" for bg in ascii_bases],
        "brandable": [f"{bg}.{role}" for role in ("sub", "root") for bg in brand_bases],
        "brand_from": [f"{bg}.brand" for bg in brand_bases] * 2,
        "brand_start_from": [f"{bg}.brand_start" for bg in brand_bases] * 2,
        "gov_start_from": [f"{bg}.gov_start" for bg in brand_bases] * 2,
        "lure_start_from": [f"{bg}.lure_start" for bg in brand_bases] * 2,
        "root_goes_on": dedup([root_of(bg) for bg in host_gns]),
        "host_goes_on": dedup([root_of(bg) for bg in host_and_dot]),
        "label_char": [f"{bg}.{role}" for bg in ascii_host_gns for role in ("sub", "root")],
        "word_end": dedup([f(bg) for bg in dot_gns + digits_gns + [gn["-"], gn["_"]] for f in (sub_of, root_of)]),
        "word_letter": [f"{bg}.{role}" for bg in ascii_letters_gns
                        for role in ("sub", "root", "brand", "brand_start", "gov_start", "lure_start", "danger")]
        + [f"{bg}.danger" for bg in latext_gns + nonlatin_host_gns],
        "care": [f"{bg}.care" for bg in ascii_bases],
        "care_start": [f"{bg}.care_start" for bg in ascii_bases],
        "care_digit": [f"{bg}.root" for bg in digits_gns],
        "care_edge": [f"{bg}.root" for bg in dedup(dot_gns + digits_gns + [gn["-"]]) if f"{bg}.root" in created_variants],
        "any_brand": [f"{bg}.{x}" for bg in brand_bases for x in ("brand", "brand_start", "gov_start", "lure_start")],
        "bare_char": ascii_host_gns + latext_gns,
        "bare_auth": [f"{bg}.auth" for bg in ascii_host_gns + latext_gns],
        "ascii_auth": [f"{bg}.auth" for bg in ascii_bases],
        "ascii_base": ascii_bases,
        "digit_base": digits_gns,
        "base_any": base_any,
        "idn_danger": idn_danger,
        "idn_start": idn_start,
        "idn_danger_all": idn_danger + idn_start,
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
        "host_root_from_auth": [root_of(bg) for bg in host_gns],
        "host_and_dot_sub": [sub_of(bg) for bg in host_and_dot],
        "host_root_from_tld": [root_of(bg) for bg in host_gns] * 2,
        "host_sub_or_root": host_sub_or_root,
        "host_danger_from_sr": host_danger_from_sr,
        "host_danger": [f"{bg}.danger" for bg in plain_host_gns],
        "puny_x_src": [f"{gn['x']}.sub", f"{gn['X']}.sub", f"{gn['x']}.root", f"{gn['X']}.root"],
        "puny_x_dst": [f"{gn['x']}.puny_start", f"{gn['X']}.puny_start", f"{gn['x']}.puny_start", f"{gn['X']}.puny_start"],
        "ascii_letter_sr": [f"{bg}.sub" for bg in ascii_letters_gns] + [f"{bg}.root" for bg in ascii_letters_gns]
        + [f"{bg}.danger" for bg in latext_gns],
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
        "pdot_from_auth": [f"{bg}.auth" for bg in pdot_bases],
        "pdot_auth": [f"{bg}.pdot_auth" for bg in pdot_bases],
        "pdot_root": [f"{bg}.pdot_root" for bg in pdot_bases],
        "pdot_danger_dst": [f"{gn['%']}.pct_start"] + [f"{bg}.danger" for bg in pdot_bases[1:]],
        "hex_sr": [f"{bg}.{role}" for bg in hex_gns for role in ("sub", "root")],
        "ipv6_body_src": [f"{bg}.auth" for bg in v6_body_bases],
        "ipv6_body": [f"{bg}.v6" for bg in v6_body_bases],
        "ipv6_all": [f"{bg}.v6" for bg in v6_all_bases],
        "ipv6_root_dst": [f"{bg}.root" for bg in v6_all_bases],
        "ipv6_danger_dst": [f"{bg}.danger" for bg in v6_body_bases],
        "nonlatin_danger_all": dedup(nonlatin_danger + nonlatin_homo_start),
        "danger_from_uinfo": [f"{gn['@']}.uinfo_start" if bg == gn["@"] else f"{bg}.danger" for bg in uinfo_gns],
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
    woff2_font["post"].formatType = 3.0  # browsers never use glyph names; the TTF keeps them for tests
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
