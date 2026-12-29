# PhishGuard extension (prototype)

A Chrome extension that adds to the font what a font cannot do: look things up.

| Layer | What it does | What leaves the browser |
|---|---|---|
| Font | Colors the link and marks tricks in the address | Nothing |
| Blocklist | Shows a warning page before a reported site opens | Nothing: the whole list is downloaded once a day from [this repository](https://github.com/elliotwutingfeng/ChongLuaDao-Phishing-Blocklist) |
| Domain age | Says when the domain was registered; under 90 days counts as suspicious | The domain name, sent to its registry, only when you open the popup |

The popup says "reported", "suspicious", "on the list of official domains" or "no data". It never says "safe".

## Try it

1. Open `chrome://extensions` and turn on Developer mode.
2. Choose "Load unpacked" and pick this `extension` folder.

After changing the font or `src/brands.json`, run `src/build_font.py` and then `extension/build.py`.
Test with `node tests/test_extension.mjs`.

## Known limits

- `.vn` registries do not publish registration dates, so the age check does not work for `.vn`.
- The page can start to load for a moment before the warning replaces it.
- Links inside pages are not colored. That would need permission to read every page.
- Ask the Chống Lừa Đảo project before publishing: the list is their data, and the copy used here is unofficial.
