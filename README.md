# PhishGuard Sans

An offline, zero-JavaScript anti-phishing OpenType font (`TTF` + `WOFF2`) derived from **Inter** (SIL OFL 1.1). All detection and highlighting runs inside standard OpenType `GSUB` + `COLRv0/CPALv0` tables—no scripts, no browser extensions, no network calls, and copy-paste preserves the exact original text.

## What it detects

| Signal | Visual style (`calt=1`) | Optional badge (`ss01=1`) |
|---|---|---|
| Registrable root domain (`eTLD+1`, incl. 39 multi-part suffixes like `.com.vn`, `.co.uk`, `.com.au`) | Bold navy `#1e3a8a` on `#dbeafe` pill | — |
| Deceptive subdomains & URL `:port/path?query` | Muted slate (`#94a3b8` / `#64748b`) | — |
| Userinfo spoofing (`https://google.com@evil.xyz`) | Bold crimson `#b91c1c` on `#fee2e2` pill | `[SPOOF]` |
| Punycode IDN labels (`xn--...`) | Bold crimson on `#fee2e2` pill | `[IDN]` |
| Cyrillic / Greek homographs (`pаypal.com`, `аррӏе.com`) | Bold crimson on `#fee2e2` pill | `[HOMO]` |
| Raw IPv4 hosts (whitelists `127.0.0.1`) | Bold crimson on `#fee2e2` pill | `[IP]` |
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

- **Visual aid only:** Anyone can disable `calt`, swap fonts, or break a shaping run with a style change or newline. Do not treat font-level rendering as a hard security boundary.
- **Browser script-run splitting:** Chromium/Blink and Safari split Latin and Cyrillic/Greek into separate shaping runs. To still catch `pаypal.com` and `аррӏе.com` in split runs, PhishGuard flags runs composed 100% of Latin-confusable Cyrillic/Greek letters with no adjacent non-confusable letter. Trade-off: standalone 1-letter Russian words like `а`/`с`/`о` can be flagged.
- **Default-ignorable controls:** All 13 invisible/Trojan Source codepoints map to `invis_alert` in `cmap` and pass HarfBuzz tests with `HB_BUFFER_FLAG_PRESERVE_DEFAULT_IGNORABLES`, but default browser/HarfBuzz shaping hides default-ignorable codepoints unless the host disables hiding.
- **Curated eTLD list:** Includes 39 common two-part suffixes (10 `.vn` + 29 global) rather than the full Public Suffix List, keeping the WOFF2 file around 93 KB.
- **Scheme-anchored:** Only triggers on `http://` and `https://` URLs so normal prose (`report.pdf`, `v1.2.3`, `user@gmail.com`, `1.500.000đ`) is left untouched.

## License

Derived from Inter (`assets/OFL.txt`) under the **SIL Open Font License 1.1**.
