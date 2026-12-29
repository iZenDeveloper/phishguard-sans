#!/usr/bin/env python3
"""Measure how many scam domains the font marks, and how many popular domains it marks by mistake.

Get the two public lists first (they are not part of this repository):
  https://raw.githubusercontent.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist/main/urls.txt
  https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz

  .venv/bin/python tests/evaluate.py urls.txt current.csv.gz          # tuning half
  .venv/bin/python tests/evaluate.py urls.txt current.csv.gz --test   # held-out half

Choose words in src/brands.json with the tuning half only, or the held-out numbers mean nothing.
"""

from __future__ import annotations

import argparse
import gzip
import random
import re
import zlib
from pathlib import Path

from test_shaping import FONT_PATH, load_shaper, shape_text

MARKS = {"brand", "short", "danger"}  # amber and red; "care" is the weaker yellow mark
TWO_PART = re.compile(r"\.(com|net|org|edu|gov|co|ac|id|io|info|biz|name|pro|health|int|ai)\.[a-z]{2}$")


def host_of(line: str) -> str:
    return re.split(r"[/?#:,]", re.sub(r"^https?://", "", line.strip().lower()))[0]


def owner(host: str) -> str:
    """Approximate registrable domain: keeps subdomains of one site in the same half."""
    return ".".join(host.split(".")[-3 if TWO_PART.search(host) else -2:])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scam", type=Path)
    parser.add_argument("popular", type=Path, help="CrUX list, .csv.gz")
    parser.add_argument("--test", action="store_true", help="use the held-out half")
    parser.add_argument("--show", type=int, default=0, metavar="N", help="print up to N popular domains marked")
    args = parser.parse_args()

    half = 1 if args.test else 0
    in_half = lambda h: zlib.crc32(owner(h).encode()) % 2 == half
    domain = re.compile(r"[a-z0-9._-]+\.[a-z0-9-]*[a-z][a-z0-9-]*")
    scam = sorted({h for h in map(host_of, args.scam.read_text().splitlines()) if domain.fullmatch(h)})
    owners = {owner(h) for h in scam}
    with gzip.open(args.popular, "rt") as fh:
        popular = sorted({h for h in map(host_of, list(fh)[1:]) if domain.fullmatch(h) and owner(h) not in owners})
    vietnam = [h for h in popular if h.endswith(".vn")]
    world = random.Random(1).sample([h for h in popular if not h.endswith(".vn")], 40000)

    font, order = load_shaper(FONT_PATH)
    for name, hosts in (("scam", scam), ("popular .vn", vietnam), ("popular, other", world)):
        hosts = [h for h in hosts if in_half(h)]
        states = {h: {b for _, b in shape_text(font, order, f"https://{h}")[8:]} for h in hosts}
        strong = [h for h in hosts if MARKS & states[h]]
        marked = [h for h in hosts if (MARKS | {"care"}) & states[h]]
        print(f"{name:15} {len(hosts):6} domains: amber or red {len(strong) / len(hosts):6.2%}, "
              f"with yellow {len(marked) / len(hosts):6.2%}")
        if name != "scam":
            for h in marked[: args.show]:
                print(f"    {h}")


if __name__ == "__main__":
    main()
