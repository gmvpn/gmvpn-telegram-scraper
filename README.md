# GMVPN Telegram Discovery Scraper

Independent MTProto discovery worker for recently published Telegram posts. It runs in the existing GMVPN backend ingestion phase, before Xray tests.

## Behavior

- Reuses the same Telegram account session and proxy settings as the established 13-channel backend scraper.
- Runs twenty-five global MTProto search terms, including protocol names and targeted proxy/config phrases, each with its own 25-message quota by default, preventing the earliest protocol terms from consuming the entire global message budget.
- Deduplicates Telegram messages across search terms before counting them against the global unique-message safety cap.
- Deduplicates extracted config links both within the run and against exact/semantic identities in the backend database.
- Extracts VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, ShadowTLS, SOCKS, HTTP(S) proxies with credentials, SSH, NaiveProxy, WireGuard and MASQUE links from message text, nested JSON strings, JSON arrays/objects and JSONL. It also scans Native sing-box, Xray and Clash YAML/JSON documents. SSR is deliberately excluded because neither pinned Core adapter supports it.
- Scans supported text/document attachments (.txt, .json, .jsonl, .ndjson, .yaml, .yml, .conf and .config), with a 5 MiB per-file limit.
- Automatic backend mode accepts messages published from **one hour before the backend cycle started** through the time of discovery. Older posts are ignored.
- Manual mode defaults to the last 60 minutes unless a different `--max-age-minutes` is supplied.
- Logs raw search hits, unique messages, duplicate messages, old messages, eligible messages, messages containing configs, candidates, and per-query counts.
- FloodWait stops the scan safely; it is never bypassed.

## Search and time limits

Automatic defaults: 60 seconds, 700 unique messages globally, 25 unique messages per search term and 1,000 candidate configs. The twenty-five query quotas are independent; the default 25-message quota per term stays below the 700-message global cap, leaving room for every search family to run in a normal cycle. duplicate message IDs returned by more than one term are not counted twice. The global unique-message cap and timeout remain safety limits.

Global MTProto search is not exhaustive coverage of every Telegram channel or message. It is limited by Telegram's search behavior and the terms above.

## Credentials

The backend automatic workflow reuses existing secrets:
- `TG_API_ID`
- `TG_API_HASH`
- `TG_SESSION_STRING`
- Existing `TG_PROXY_*` settings, when configured.

The manual workflow uses those same secret names. No additional discovery secrets are required. Secrets and session strings must never be committed to this repository.

## Manual dry-run

The manual workflow reports candidates without inserting them into the backend database or changing subscription publication. Run it from Actions > Telegram discovery manual test.

Equivalent local command:

    PYTHONPATH=/path/to/gmvpn-backend python run_scraper.py --mode manual --max-age-minutes 60 --max-messages 700 --per-query-limit 100 --max-configs 1000 --timeout-seconds 120 --dry-run

## Backend integration

The worker is called during the existing backend collection phase, sequentially after the established 13-channel scraper disconnects. It does not start another backend cycle, run Xray tests, publish subscriptions, or modify Probe behavior.
