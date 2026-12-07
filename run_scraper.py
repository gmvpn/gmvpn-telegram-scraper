from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from telethon import TelegramClient
from telethon.errors import FloodWaitError
from telethon.sessions import StringSession

try:
    import socks
except Exception:
    socks = None

try:
    from app.config_links import CONFIG_REGEX, canonical_protocol, normalize_config_link
    from app.deduplicator import calculate_dedup_hash
    from app.db import Database
except ImportError:
    CONFIG_REGEX = None
    canonical_protocol = None
    normalize_config_link = None
    calculate_dedup_hash = None
    Database = None

SEARCH_TERMS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "v2ray config", "کانفیگ")
DEFAULT_MAX_MESSAGES = 160
DEFAULT_MAX_CONFIGS = 100
DEFAULT_TIMEOUT_SECONDS = 60
PER_QUERY_LIMIT = 40


def parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GMVPN new-only Telegram MTProto discovery")
    parser.add_argument("--mode", choices=("manual", "automatic"), default="manual")
    parser.add_argument("--since", help="Only process messages at or after this ISO-8601 timestamp")
    parser.add_argument("--max-age-minutes", type=int, default=30)
    parser.add_argument("--max-messages", type=int, default=DEFAULT_MAX_MESSAGES)
    parser.add_argument("--max-configs", type=int, default=DEFAULT_MAX_CONFIGS)
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def extract_candidates(text: str, source: str, message_id: int, message_date: datetime):
    if not CONFIG_REGEX:
        raise RuntimeError("Backend modules unavailable; set PYTHONPATH to backend source")
    seen = set()
    for match in CONFIG_REGEX.finditer(text or ""):
        link = normalize_config_link(match.group())
        if not link:
            continue
        link_hash = hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()
        if link_hash in seen:
            continue
        seen.add(link_hash)
        yield (link, link_hash, canonical_protocol(link), source, message_id, message_date)


async def discover(args) -> int:
    # Reuse the same credentials as the existing 13-channel backend scraper.
    # Dedicated TG_DISCOVERY_* names remain accepted for standalone manual runs.
    api_id = int(os.getenv("TG_API_ID") or os.getenv("TG_DISCOVERY_API_ID", "0"))
    api_hash = (os.getenv("TG_API_HASH") or os.getenv("TG_DISCOVERY_API_HASH", "")).strip()
    session_string = (os.getenv("TG_SESSION_STRING") or os.getenv("TG_DISCOVERY_SESSION_STRING", "")).strip()
    if not api_id or not api_hash or not session_string:
        raise RuntimeError("TG_API_ID, TG_API_HASH and TG_SESSION_STRING (or TG_DISCOVERY_* equivalents) are required")

    proxy = None
    proxy_host = (os.getenv("TG_PROXY_HOST") or "").strip()
    proxy_port = (os.getenv("TG_PROXY_PORT") or "").strip()
    if proxy_host and proxy_port.isdigit() and int(proxy_port) > 0:
        if socks is None:
            raise RuntimeError("PySocks is required when TG_PROXY_HOST/TG_PROXY_PORT are configured")
        proxy = (
            socks.SOCKS5,
            proxy_host,
            int(proxy_port),
            os.getenv("TG_PROXY_RDNS", "true").lower() not in {"0", "false", "no"},
            os.getenv("TG_PROXY_USER") or None,
            os.getenv("TG_PROXY_PASS") or None,
        )

    since = parse_datetime(args.since) if args.since else (
        datetime.now(timezone.utc) - timedelta(minutes=max(1, args.max_age_minutes))
    )
    max_messages = max(1, args.max_messages)
    max_configs = max(1, args.max_configs)
    timeout_seconds = max(10, args.timeout_seconds)
    client = TelegramClient(
        StringSession(session_string), api_id, api_hash,
        proxy=proxy,
        connection_retries=1, request_retries=1, auto_reconnect=False, timeout=15,
    )

    started = time.monotonic()
    messages_seen = 0
    candidates = []
    seen_hashes = set()
    stop_reason = "search terms exhausted"

    async def scan():
        nonlocal messages_seen, stop_reason
        await client.connect()
        if not await client.is_user_authorized():
            raise RuntimeError("MTProto session is not authorized")
        for term in SEARCH_TERMS:
            if messages_seen >= max_messages or len(candidates) >= max_configs:
                stop_reason = "configured limit reached"
                break
            async for message in client.iter_messages(
                None, search=term, limit=min(PER_QUERY_LIMIT, max_messages - messages_seen),
            ):
                if messages_seen >= max_messages or len(candidates) >= max_configs:
                    stop_reason = "configured limit reached"
                    break
                messages_seen += 1
                message_date = message.date
                if message_date is None:
                    continue
                if message_date.tzinfo is None:
                    message_date = message_date.replace(tzinfo=timezone.utc)
                message_date = message_date.astimezone(timezone.utc)
                if message_date < since:
                    continue
                body = message.message or ""
                chat = getattr(message, "chat", None)
                username = getattr(chat, "username", None)
                chat_id = getattr(chat, "id", None) or getattr(message, "chat_id", None)
                source = f"telegram-global:{username or chat_id or 'unknown'}"
                for row in extract_candidates(body, source, message.id, message_date):
                    if row[1] in seen_hashes:
                        continue
                    seen_hashes.add(row[1])
                    candidates.append(row)
                    if len(candidates) >= max_configs:
                        stop_reason = "config limit reached"
                        break
            if stop_reason == "configured limit reached":
                break

    try:
        try:
            await asyncio.wait_for(scan(), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            stop_reason = "timeout reached"
        except FloodWaitError as exc:
            stop_reason = f"Telegram FloodWait ({exc.seconds}s); safely deferred"
            print(f"RATE_LIMIT wait_seconds={exc.seconds}", flush=True)

        print(
            f"DISCOVERY mode={args.mode} messages={messages_seen} candidates={len(candidates)} "
            f"elapsed={time.monotonic()-started:.1f}s stop_reason={stop_reason} "
            f"since={since.isoformat()}",
            flush=True,
        )

        if args.dry_run:
            for link, _, protocol, source, message_id, message_date in candidates:
                print(f"CANDIDATE protocol={protocol} source={source} message_id={message_id} "
                      f"date={message_date.isoformat()} link={link}")
            return len(candidates)

        if Database is None or calculate_dedup_hash is None:
            raise RuntimeError("Backend database modules are unavailable")
        sqlite_path = os.getenv("SQLITE_PATH", "").strip()
        if not sqlite_path:
            raise RuntimeError("SQLITE_PATH is required for automatic database ingestion")
        database = Database(SimpleNamespace(sqlite_path=sqlite_path))
        link_hashes = [row[1] for row in candidates]
        dedup_hashes = [calculate_dedup_hash(row[0]) for row in candidates]
        existing_links, existing_dedup = database.get_existing_config_identities(
            link_hashes, [value for value in dedup_hashes if value]
        )
        fresh = []
        for row in candidates:
            semantic_hash = calculate_dedup_hash(row[0])
            if row[1] in existing_links or (semantic_hash and semantic_hash in existing_dedup):
                continue
            fresh.append(row)
        if fresh:
            database.batch_insert_configs(fresh)
        print(f"INGEST inserted={len(fresh)} already_present={len(candidates)-len(fresh)}", flush=True)
        return len(fresh)
    finally:
        if client.is_connected():
            await client.disconnect()


def main() -> int:
    args = build_parser().parse_args()
    if args.mode == "automatic" and args.dry_run:
        raise SystemExit("--dry-run is only supported in manual mode")
    return asyncio.run(discover(args))


if __name__ == "__main__":
    raise SystemExit(main())
