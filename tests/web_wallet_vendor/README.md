# Pinned copies of the web wallet libraries

`tests/test_web_wallet_browser.py` runs `web-wallet/index.html` in headless Chrome with no network access.
The test answers each CDN request of the page with the file at `<host>/<path>` in this folder.
The files are the exact bytes that the CDN gave for the URLs in `web-wallet/index.html`.

| Library | Version | Source | License |
|---|---|---|---|
| Bootstrap (CSS and the JS bundle with Popper) | 5.3.0 | cdn.jsdelivr.net | MIT, `LICENSE` |
| Popper, in the Bootstrap JS bundle | @popperjs/core 2.11.8 | cdn.jsdelivr.net | MIT, `LICENSE-popper` in the Bootstrap folder |
| CodeMirror | 5.65.13 | cdnjs.cloudflare.com | MIT, `LICENSE` |
| @noble/curves | 1.2.0 | esm.sh (es2022 build) | MIT, `LICENSE` |
| @noble/hashes | 1.3.2 | esm.sh (es2022 build) | MIT, `LICENSE` |

When `web-wallet/index.html` changes a library URL, add the new files here with the same path.
Keep the license file of each library next to its files.
