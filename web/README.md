# PhishGuard for phones

A web page that checks links in a text message. It works in every phone browser, offline after the first visit.

- **Android:** once installed to the home screen it appears in the Share menu, so a message can be sent to it directly.
- **iPhone:** Safari has no share target for web apps. Copy the message, open the page and tap "Dán tin nhắn".

The message stays on the phone: shared text goes through the service worker, and the blocklist is downloaded whole. Only the domain name is sent, to its registry, to read the registration date.

Host this folder on any HTTPS static host. `check.js`, `marks.js`, `lists.json` and the font are copies: edit them in `extension/` or `src/`, then run `src/build_apps.py`.
`rdap.json` is a hand-made extract of IANA's RDAP list. Endings that are missing there simply show no date.
