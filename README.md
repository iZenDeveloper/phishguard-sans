# PhishGuard Sans

An offline, zero-JavaScript anti-phishing OpenType font (`TTF` + `WOFF2`) derived from **Inter** (SIL OFL 1.1). All detection and highlighting runs inside standard OpenType `GSUB` + `COLRv0/CPALv0` tables—no scripts, no browser extensions, no network calls, and copy-paste preserves the exact original text.

## What it detects

| Signal | Visual style (`calt=1`) | Optional badge (`ss01=1`) |
|---|---|---|
| Registrable root domain (`eTLD+1`, incl. all 82 `.vn` suffixes from the Public Suffix List, such as `.com.vn`, `.id.vn`, `.hanoi.vn`, and 29 common global ones like `.co.uk`) | Bold navy `#1e3a8a` on `#dbeafe` pill | — |
| Deceptive subdomains & URL `:port/path?query` | Muted slate (`#94a3b8` / `#64748b`) | — |
| Userinfo spoofing (`https://google.com@evil.xyz`, `https://google.com%2Flogin!@evil.xyz`) | Bold crimson `#b91c1c` on `#fee2e2` pill | `[SPOOF]` |
| Punycode IDN labels (`xn--...`) | Bold crimson on `#fee2e2` pill | `[IDN]` |
| Cyrillic / Greek homographs (`pаypal.com`, `аррӏе.com`) | Bold crimson on `#fee2e2` pill | `[HOMO]` |
| Accented Latin, IPA look-alikes and symbols in the host (`vietcombạnk.com`, `google.com⁄login.evil.xyz`, `google.com。evil.xyz`) | Only the odd character in bold crimson on `#fee2e2` pill | `[IDN]` |
| Raw IPv4 hosts, incl. integer, hex and short forms (`3107316997`, `0xb9dc6504`, `192.168`); whitelists `127.0.0.1` | Bold crimson on `#fee2e2` pill | `[IP]` |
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

## Usage (CSS)

```css
@font-face {
  font-family: "PhishGuard Sans";
  src: url("/PhishGuardSans.woff2") format("woff2");
}

.url-guard {
  font-family: "PhishGuard Sans", sans-serif;
  font-feature-settings: "calt" 1;
  /* Required: a URL that wraps is shaped line by line, and the wrong domain lights up */
  white-space: nowrap;
  overflow-x: auto;
  /* Enable diagnostic badges: */
  /* font-feature-settings: "calt" 1, "ss01" 1; */
}
```

## Live Zero-JS Demo

Open `demo/index.html` over any local HTTP server:

```bash
python3 -m http.server 8765
# Then visit http://localhost:8765/demo/
```

## Known limitations

- **Visual aid only:** Anyone can disable `calt`, swap fonts, or break a shaping run with a style change. Do not treat font-level rendering as a hard security boundary.
- **URLs must not wrap:** Browsers shape each line on its own. If `https://vcb.com.vn.secure-login.phish.top` wraps after `secure-`, the first line highlights `vn.secure-` as the root domain. Always set `white-space: nowrap` on the element that holds the URL.
- **Characters outside the font:** Spaces, CJK letters and emoji end the shaping run, so `https://google.com漢.evil.xyz` still highlights `google.com`.
- **Ideographic dots in Chromium:** `https://google.com。evil.xyz` is one run in HarfBuzz, but Chromium splits it at `。`. There `google.com` stays blue and only the `。` turns red.
- **Quotes and brackets before a dot:** `https://google.com').evil.xyz` still highlights `google.com`. Browsers accept that host, but it is indistinguishable from code such as `fetch('https://google.com').then()`.
- **Vietnamese IDNs are flagged too:** `https://tiếngviệt.vn` can be a legitimate domain. Its accented letters turn red, just like its `xn--` form.
- **Browser script-run splitting:** Chromium/Blink and Safari split Latin and Cyrillic/Greek into separate shaping runs. To still catch `pаypal.com` and `аррӏе.com` in split runs, PhishGuard flags runs composed 100% of Latin-confusable Cyrillic/Greek letters with no adjacent non-confusable letter. Trade-off: standalone 1-letter Russian words like `а`/`с`/`о` can be flagged.
- **Default-ignorable controls:** All 13 invisible/Trojan Source codepoints map to `invis_alert` in `cmap` and pass HarfBuzz tests with `HB_BUFFER_FLAG_PRESERVE_DEFAULT_IGNORABLES`, but default browser/HarfBuzz shaping hides default-ignorable codepoints unless the host disables hiding.
- **Curated eTLD list:** Includes 82 `.vn` suffixes and 29 common global ones rather than the full Public Suffix List, keeping the WOFF2 file around 131 KB. Hosting suffixes such as `vercel.app` or `github.io` are highlighted as the root domain.
- **Scheme-anchored:** Only triggers on `http://` and `https://` URLs so normal prose (`report.pdf`, `v1.2.3`, `user@gmail.com`, `1.500.000đ`) is left untouched.

## License

Derived from Inter (`assets/OFL.txt`) under the **SIL Open Font License 1.1**.
