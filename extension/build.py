#!/usr/bin/env python3
"""Copy the font and export the domain lists the extension needs. Run after src/build_font.py."""

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from build_font import BRANDS, MULTI_PART_ETLDS  # noqa: E402

official = {d["domain"]: b["name"] for b in BRANDS["brands"] for d in b["domains"]}
official.update({d["domain"]: "Cơ quan nhà nước" for d in BRANDS["authorities"]["domains"]})
first_hosting = MULTI_PART_ETLDS.index("vercel.app")
lists = {
    "suffixes": MULTI_PART_ETLDS,
    "hosting": MULTI_PART_ETLDS[first_hosting:],
    "official": official,
    "officialSuffixes": [x["suffix"] for x in BRANDS["official_suffixes"]],
    "shorteners": BRANDS["shorteners"],
}
out = ROOT / "extension"
(out / "lists.json").write_text(json.dumps(lists, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
shutil.copy(ROOT / "dist" / "PhishGuardSans.woff2", out / "PhishGuardSans.woff2")
shutil.copy(ROOT / "dist" / "OFL.txt", out / "OFL.txt")
print(f"{len(official)} official domains, {len(MULTI_PART_ETLDS)} suffixes")
