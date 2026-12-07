# GMVPN Telegram Discovery Scraper

Independent MTProto discovery worker for newly published Telegram posts. It is designed to run in the existing GMVPN backend ingestion phase, before Xray tests.

## Behavior

- Dedicated Telegram user account and Telethon StringSession.
- Global MTProto message search; no historical channel crawling.
- Strict message-date cutoff; old posts are ignored.
- Reuses the backend canonical config parser and database adapter.
- Checks exact-link and semantic hashes against the current raw_configs table.
- If a config was deleted from raw_configs, a new post containing it can add it again.
- Credentials and session strings never belong in the repository.

## Limits

Automatic defaults: 60 seconds, 160 messages and 100 candidate configs. FloodWait stops the scan safely. Global search is not exhaustive coverage of all Telegram content. This version does not authorize paid Telegram Stars searches.

## Secrets

TG_DISCOVERY_API_ID, TG_DISCOVERY_API_HASH, TG_DISCOVERY_SESSION_STRING. Automatic ingestion also requires SQLITE_PATH and backend source on PYTHONPATH.

## Manual dry-run

Install requirements and run:

    PYTHONPATH=/path/to/gmvpn-backend python run_scraper.py --mode manual --max-age-minutes 30 --max-messages 100 --max-configs 50 --timeout-seconds 120 --dry-run

Manual workflow runs are dry-run by default and do not change production data.

## Backend integration

The worker is called during the existing backend collection phase. It does not start another backend cycle, run Xray tests, publish subscriptions, or modify Probe behavior.
