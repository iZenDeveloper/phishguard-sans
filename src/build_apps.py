#!/usr/bin/env python3
"""Copy the font, the domain lists and the shared code into extension/ and web/. Run after src/build_font.py."""

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
from build_font import BRANDS, MULTI_PART_ETLDS  # noqa: E402

official = {d["domain"]: b["name"] for b in BRANDS["brands"] for d in b["domains"]}
official.update({d["domain"]: "Cơ quan nhà nước" for d in BRANDS["authorities"]["domains"]})
first_hosting = MULTI_PART_ETLDS.index("vercel.app")
# Real domains where strangers publish: the domain being right says nothing about who sent the link
PLATFORMS = """facebook.com fb.com fb.me m.me messenger.com instagram.com threads.net threads.com tiktok.com youtube.com
youtu.be zalo.me t.me telegram.me telegram.org whatsapp.com wa.me x.com twitter.com discord.com discord.gg sites.google.com
docs.google.com drive.google.com forms.gle forms.office.com notion.so canva.com linktr.ee medium.com reddit.com
shopee.vn lazada.vn tiki.vn chotot.com""".split()
lists = {
    "platforms": PLATFORMS,
    "suffixes": MULTI_PART_ETLDS,
    "hosting": MULTI_PART_ETLDS[first_hosting:],
    "official": official,
    "officialSuffixes": [x["suffix"] for x in BRANDS["official_suffixes"]],
    "shorteners": BRANDS["shorteners"],
}
for out in (ROOT / "extension", ROOT / "web"):
    (out / "lists.json").write_text(json.dumps(lists, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    shutil.copy(ROOT / "dist" / "PhishGuardSans.woff2", out / "PhishGuardSans.woff2")
    shutil.copy(ROOT / "dist" / "OFL.txt", out / "OFL.txt")
for shared in ("check.js", "marks.js"):  # edit these in extension/
    shutil.copy(ROOT / "extension" / shared, ROOT / "web" / shared)
print(f"{len(official)} official domains, {len(MULTI_PART_ETLDS)} suffixes")
