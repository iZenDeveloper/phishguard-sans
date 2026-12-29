# PhishGuard Sans

> **Blue does not mean safe.** The font shows which domain a link really belongs to and points out known tricks. Most scam sites have names that give nothing away: on 17,000 of them the font marks about 6 in 10, and most of those marks are only a yellow "check this".

An offline, zero-JavaScript anti-phishing OpenType font (`TTF` + `WOFF2`) derived from **Inter** (SIL OFL 1.1). All detection and highlighting runs inside standard OpenType `GSUB` + `COLRv0/CPALv0` tables—no scripts, no browser extensions, no network calls, and copy-paste preserves the exact original text.

## What it detects

| Signal | Visual style (`calt=1`) | Optional badge (`ss01=1`, Vietnamese with `ss02=1`) |
|---|---|---|
| Registrable root domain (`eTLD+1`, incl. all 82 `.vn` suffixes from the Public Suffix List, such as `.com.vn`, `.id.vn`, `.hanoi.vn`, 29 common global ones like `.co.uk`, and 67 free-hosting suffixes like `.vercel.app` or `.github.io`) | Bold navy `#1e3a8a` on `#dbeafe` pill | — |
| Deceptive subdomains & URL `:port/path?query` | Muted slate (`#94a3b8` / `#64748b`) | — |
| Userinfo spoofing (`https://google.com@evil.xyz`, `https://google.com%2Flogin!@evil.xyz`) | Bold crimson `#b91c1c` on `#fee2e2` pill | `[SPOOF]` |
| Punycode IDN labels (`xn--...`) | Bold crimson on `#fee2e2` pill | `[IDN]` |
| Cyrillic / Greek homographs (`pаypal.com`, `аррӏе.com`) | Bold crimson on `#fee2e2` pill | `[HOMO]` |
| Names of Vietnamese banks, wallets, shops, games, carriers and airlines outside their official domains, incl. look-alike letters (`vietc0mbank.com`, `vietcornbank.com`) and, for names of 10+ letters, one letter added, dropped or replaced (`vietcombaink.com`) | Bold amber on `#fef3c7` pill | `[BRAND?]` |
| Government words outside `.gov.vn` (`bcavneid.com`, `dichvucong.dulieuquocgia.com`) | Bold amber on `#fef3c7` pill | `[GOV?]` |
| Bait words: loans, card cash-out, prizes, game top-ups, betting on MoMo digits (`vaytiennhanh24h.top`) | Bold amber on `#fef3c7` pill | `[LURE?]` |
| Link shorteners (`bit.ly`, `bom.so`, `by.com.vn`, ...) | Bold amber on `#fef3c7` pill | `[SHORT]` |
| Weaker signs in the root domain: endings that scammers favor (`.xyz`, `.top`, `.vip`, ...), three or more digits in a row, betting numbers (`68`, `88`), `vn` as a separate word (`gov.vn.com`, `vn-cm.info`), free hosting (`shop.pages.dev`), and a few words. `.vn` names are exempt from everything except look-alikes, brands and bait words | Bold navy on `#fef08a` yellow pill | `[CHECK]` |
| Capital `I`, small `l` and `0` in a host (`paypaI.com`) | Drawn as serifed `I`, tailed `l`, slashed `0` | — |
| Accented Latin, IPA look-alikes and symbols in the host (`vietcombạnk.com`, `google.com⁄login.evil.xyz`, `google.com。evil.xyz`) | Only the odd character in bold crimson on `#fee2e2` pill | `[IDN]` |
| Percent-encoded host obfuscation (`%2e` / `%2E` label separator and any `%XX` in host) | Bold crimson on `#fee2e2` pill | `[SPOOF]` |
| Raw IPv4 hosts, incl. integer, hex and short forms (`3107316997`, `0xb9dc6504`, `192.168`), and bracketed IPv6 hosts (`[2001:db8::1]`); whitelists `127.0.0.1` and `[::1]` | Bold crimson on `#fee2e2` pill | `[IP]` |
| Insecure `http://` scheme | Bold amber `#b45309` on `#fef3c7` pill | `[NO-TLS]` |
| Invisible / Trojan Source Bidi controls (`U+200B..U+200D`, `U+FEFF`, `U+202A..U+202E`, `U+2066..U+2069`) | Solid red `#dc2626` `[!]` glyph in `cmap` | — |

## Build & test

```bash
uv venv
uv pip install fonttools brotli uharfbuzz
.venv/bin/python src/build_font.py
.venv/bin/python tests/test_shaping.py
```

Outputs in `dist/`:
- `dist/PhishGuardSans.ttf`
- `dist/PhishGuardSans.woff2`
- `dist/OFL.txt`

## OpenType features

| Feature | Effect |
|---|---|
| `calt` | Colors (on by default) |
| `ss01` | Short English badges: `[SPOOF]`, `[BRAND?]`, `[GOV?]`, `[LURE?]`, `[CHECK]`, `[SHORT]`, `[IDN]`, `[HOMO]`, `[IP]`, `[NO-TLS]` |
| `ss02` | The same badges in Vietnamese: `[GIẢ MẠO]`, `[NHÁI?]`, `[GIẢ CƠ QUAN?]`, `[MỒI NHỬ?]`, `[CẨN THẬN]`, `[LINK RÚT GỌN]`, `[CHỮ LẠ]`, `[SỐ IP]`, `[KHÔNG BẢO MẬT]` |
| `ss03` | Also treats `name.tld` without `https://` as a link, for text messages |

The font has a light and a dark color palette (`font-palette: dark`).

## Word lists

`src/brands.json` holds brands with their official domains and a source for each domain, government words, and bait words. Rebuild the font after editing it.

- Hosts under a listed domain, and every `.gov.vn` host, are never marked. A wrong entry silences the warning for that site, so add a domain only with a source.
- `needs_review` lists genuine-looking domains that no source confirmed. They are marked amber for now.

- `care` holds the yellow signs. `known_sites` lists well-known sites that would otherwise turn yellow (`1688.com`).

Amber means "this name does not belong here". Yellow is weaker: "look twice before you type anything". Neither says "this is a scam".

## How well it works

Measured with `tests/evaluate.py` on the [Chống Lừa Đảo blocklist](https://github.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist) and the [CrUX list](https://github.com/zakird/crux-top-lists) of popular sites (December 2026). Words were chosen on one half of the domains and scored on the other half.

| Held-out half | v0.4 | v0.5 amber or red | v0.5 with yellow |
|---|---|---|---|
| Vietnamese scam list (17,217) | 19.8% | 19.8% | 61.5% |
| The same, one per name pattern (6,751) | 20.9% | – | 55.1% |
| Turkish government list, USOM (sample of 20,000) | 1.1% | – | 43.0% |
| Google-flagged hosts (sample of 20,000) | 0.2% | – | 51.6% |
| Popular `.vn` domains (2,411) | 0.8% | 0.8% | 0.8% |
| Other popular domains (19,856) | 0.2% | 0.2% | 8.2% |

- The USOM and Google rows use [these](https://github.com/elliotwutingfeng/USOM-Blocklists) [lists](https://github.com/elliotwutingfeng/Inversion-DNSBL-Blocklists); their other halves helped to choose the endings.
- "One per name pattern" counts `sd3718.xyz` and `sd8729.xyz` once, so large campaigns weigh less.
- Many of the popular domains that turn yellow are betting, adult and piracy sites, but some are ordinary sites. That is why yellow is only a hint.
- The Vietnamese list has no dates, and scammers change habits. Measure again before relying on these numbers.

## Usage (CSS)

```css
@font-face {
  font-family: "PhishGuard Sans";
  src: url("/PhishGuardSans.woff2") format("woff2");
}

.url-guard {
  font-family: "PhishGuard Sans", sans-serif;
  /* Colors and Vietnamese badges; add "ss03" 1 for text messages */
  font-feature-settings: "calt" 1, "ss02" 1;
  /* Required: a URL that wraps is shaped line by line, and the wrong domain lights up */
  white-space: nowrap;
  overflow-x: auto;
}

@media (prefers-color-scheme: dark) {
  .url-guard { font-palette: dark; }
}
```

## Live Zero-JS Demo

Open `demo/index.html` over any local HTTP server:

```bash
python3 -m http.server 8765
# Then visit http://localhost:8765/demo/
```

## Phones

`web/` is a page where people paste or share a message to check its links. See `web/README.md`. Apps such as Zalo and Messages do not let users change their font, so the font alone cannot help there.

## Browser extension (prototype)

`extension/` looks up reported sites and domain age, which a font cannot do. See `extension/README.md`.

## Known limitations

- **Visual aid only:** Anyone can disable `calt`, swap fonts, or break a shaping run with a style change. Do not treat font-level rendering as a hard security boundary.
- **URLs must not wrap:** Browsers shape each line on its own. If `https://google.com.vn.secure-login.phish.top` wraps after `secure-`, the first line highlights `vn.secure-` as the root domain. Always set `white-space: nowrap` on the element that holds the URL.
- **Characters outside the font:** Spaces, CJK letters and emoji end the shaping run, so `https://google.com漢.evil.xyz` still highlights `google.com`.
- **Ideographic dots in Chromium:** `https://google.com。evil.xyz` is one run in HarfBuzz, but Chromium splits it at `。`. There `google.com` stays blue and only the `。` turns red.
- **Quotes and brackets before a dot:** `https://google.com').evil.xyz` still highlights `google.com`. Browsers accept that host, but it is indistinguishable from code such as `fetch('https://google.com').then()`.
- **Vietnamese IDNs are flagged too:** `https://tiếngviệt.vn` can be a legitimate domain. Its accented letters turn red, just like its `xn--` form.
- **Browser script-run splitting:** Chromium/Blink and Safari split Latin and Cyrillic/Greek into separate shaping runs. To still catch `pаypal.com` and `аррӏе.com` in split runs, PhishGuard flags runs composed 100% of Latin-confusable Cyrillic/Greek letters with no adjacent non-confusable letter. Trade-off: standalone 1-letter Russian words like `а`/`с`/`о` can be flagged.
- **Default-ignorable controls:** All 13 invisible/Trojan Source codepoints map to `invis_alert` in `cmap` and pass HarfBuzz tests with `HB_BUFFER_FLAG_PRESERVE_DEFAULT_IGNORABLES`, but default browser/HarfBuzz shaping hides default-ignorable codepoints unless the host disables hiding.
- **Curated eTLD list:** Includes 82 `.vn` suffixes, 29 common global ones and 67 free-hosting suffixes rather than the full Public Suffix List, keeping the WOFF2 file compact.
- **Word lists are static:** No amber does not mean safe. See the numbers above.
- **Bare domains are opt-in:** By default only `http://` and `https://` URLs are styled. With `ss03`, a word typed right after a full stop (`đẹp.shop`) also counts as a domain. File names, versions, prices and email addresses stay plain (as a trade-off, bare strings with `@` such as `google.com@evil.xyz` without a scheme are also skipped as email addresses).
- **Cross-engine coverage:** Verified on HarfBuzz (`uharfbuzz`), Chromium (`ego-browser`), and macOS CoreText (`CTLineCreateWithAttributedString`, 8/8 sample URLs shaped identically with zero lookup truncation). Safari browser UI, iOS, Windows DirectWrite, and Firefox have not been tested yet.

## License

Derived from Inter (`assets/OFL.txt`) under the **SIL Open Font License 1.1**.
