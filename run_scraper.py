from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from telethon import TelegramClient
from telethon.errors import FloodWaitError
from telethon.sessions import StringSession

try:
    import socks
except Exception:
    socks = None

try:
    from app.config_links import CONFIG_REGEX, canonical_protocol, extract_config_candidates, normalize_config_link
    from app.deduplicator import calculate_dedup_hash
    from app.db import Database
except ImportError:
    CONFIG_REGEX = None
    canonical_protocol = None
    normalize_config_link = None
    extract_config_candidates = None
    calculate_dedup_hash = None
    Database = None


SEARCH_TERMS = (
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "hy2",
    "hysteria",
    "tuic",
    "anytls",
    "shadowtls",
    "socks5",
    "naive",
    "wireguard",
    "wireguard config",
    "masque",
    "naiveproxy",
    "socks proxy",
    "ssh proxy",
    "http proxy",
    "https proxy",
    "xray config",
    "sing-box",
    "clash config",
    "v2ray config",
    "کانفیگ",
)
DEFAULT_MAX_MESSAGES = 700
DEFAULT_MAX_CONFIGS = 1000
DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_PER_QUERY_LIMIT = 25
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
TEXT_MIME_TYPES = {
    "text/plain",
    "text/html",
    "application/json",
    "text/json",
    "application/x-ndjson",
    "application/ndjson",
}


def parse_datetime(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def effective_cutoff(args) -> datetime:
    if args.since:
        cycle_start = parse_datetime(args.since)
        return cycle_start - timedelta(minutes=max(0, args.lookback_minutes))
    return datetime.now(timezone.utc) - timedelta(minutes=max(1, args.max_age_minutes))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GMVPN new-only Telegram MTProto discovery")
    parser.add_argument("--mode", choices=("manual", "automatic"), default="manual")
    parser.add_argument("--since", help="Backend cycle start timestamp (ISO-8601)")
    parser.add_argument("--lookback-minutes", type=int, default=60)
    parser.add_argument("--max-age-minutes", type=int, default=60)
    parser.add_argument("--max-messages", type=int, default=DEFAULT_MAX_MESSAGES,
                        help="Global safety cap for unique messages across all search terms")
    parser.add_argument("--per-query-limit", type=int, default=DEFAULT_PER_QUERY_LIMIT,
                        help="Independent result budget for each search term")
    parser.add_argument("--max-configs", type=int, default=DEFAULT_MAX_CONFIGS)
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def _walk_json_strings(value):
    """Yield every string value nested in JSON objects/lists."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            # Include keys as text too: some exports place URI fragments in keys.
            if isinstance(key, str):
                yield key
            yield from _walk_json_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_json_strings(child)


def _candidate_texts(text: str):
    """Yield original text and nested string values from JSON/JSONL documents."""
    if not text:
        return
    yield text
    stripped = text.strip()
    if not stripped:
        return

    # Whole-document JSON, including arrays and exported subscription objects.
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, TypeError):
        parsed = None
    if parsed is not None:
        yield from _walk_json_strings(parsed)
        return

    # JSONL: independently decode each line without rejecting mixed text files.
    for line in stripped.splitlines():
        line = line.strip()
        if not line or not (line.startswith("{") or line.startswith("[")):
            continue
        try:
            parsed_line = json.loads(line)
        except json.JSONDecodeError:
            continue
        yield from _walk_json_strings(parsed_line)


def extract_candidates(text: str, source: str, message_id: int, message_date: datetime):
    if not CONFIG_REGEX or not extract_config_candidates:
        raise RuntimeError("Backend modules unavailable; set PYTHONPATH to backend source")
    seen = set()
    for candidate_text in _candidate_texts(text or ""):
        # Reuse the backend's canonical extractor so Telegram has identical
        # URI, Base64, Clash YAML, native sing-box/Xray JSON/YAML and
        # WireGuard wg-quick behavior instead of scanning only URI strings.
        extracted = extract_config_candidates(candidate_text)
        if not extracted:
            extracted = [match.group() for match in CONFIG_REGEX.finditer(candidate_text)]
        for candidate in extracted:
            link = normalize_config_link(candidate)
            if not link:
                continue
            link_hash = hashlib.md5(link.encode("utf-8", "ignore")).hexdigest()
            if link_hash in seen:
                continue
            seen.add(link_hash)
            yield (
                link,
                link_hash,
                canonical_protocol(link),
                source,
                message_id,
                message_date,
            )


def _message_key(message):
    """Return a globally safe Telegram message identity (peer ID + local ID)."""
    message_id = getattr(message, "id", None)
    if message_id is None:
        return None
    peer_id = getattr(message, "chat_id", None)
    if peer_id is None:
        peer = getattr(message, "peer_id", None)
        peer_id = (
            getattr(peer, "channel_id", None)
            or getattr(peer, "chat_id", None)
            or getattr(peer, "user_id", None)
            or str(peer)
        )
    return (str(peer_id), int(message_id))


def _is_text_attachment(message) -> bool:
    media = getattr(message, "media", None)
    document = getattr(media, "document", None)
    if document is None:
        return False
    mime = (getattr(document, "mime_type", None) or "").lower()
    file_info = getattr(message, "file", None)
    name = (getattr(file_info, "name", None) or "").lower()
    return mime in TEXT_MIME_TYPES or name.endswith(
        (".txt", ".text", ".json", ".jsonl", ".ndjson", ".yaml", ".yml", ".conf", ".config")
    )


async def _message_texts(message, temp_dir: str):
    """Yield message body plus supported, size-bounded text/document contents."""
    body = getattr(message, "message", None) or ""
    if body:
        yield body

    if not _is_text_attachment(message):
        return

    document = getattr(getattr(message, "media", None), "document", None)
    size = getattr(document, "size", None)
    if size is not None and size > MAX_ATTACHMENT_BYTES:
        print(
            f"ATTACHMENT skipped message_id={message.id} reason=size_limit bytes={size}",
            flush=True,
        )
        return

    path = None
    try:
        path = await message.download_media(file=temp_dir)
        if not path:
            return
        attachment = Path(path)
        if not attachment.is_file() or attachment.stat().st_size > MAX_ATTACHMENT_BYTES:
            print(
                f"ATTACHMENT skipped message_id={message.id} reason=download_size_limit",
                flush=True,
            )
            return
        try:
            content = attachment.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            content = attachment.read_text(encoding="utf-8", errors="replace")
        if content:
            print(
                f"ATTACHMENT scanned message_id={message.id} bytes={attachment.stat().st_size}",
                flush=True,
            )
            yield content
    except Exception as exc:
        print(
            f"ATTACHMENT error message_id={message.id} error={type(exc).__name__}: {exc}",
            flush=True,
        )
    finally:
        if path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass


async def discover(args) -> int:
    # Automatic backend mode reuses the same three Telegram secrets as the
    # established 13-channel scraper. Dedicated names remain for manual runs.
    api_id_value = os.getenv("TG_API_ID") or os.getenv("TG_DISCOVERY_API_ID", "0")
    api_id = int(api_id_value)
    api_hash = (os.getenv("TG_API_HASH") or os.getenv("TG_DISCOVERY_API_HASH", "")).strip()
    session_string = (
        os.getenv("TG_SESSION_STRING") or os.getenv("TG_DISCOVERY_SESSION_STRING", "")
    ).strip()
    if not api_id or not api_hash or not session_string:
        raise RuntimeError(
            "TG_API_ID, TG_API_HASH and TG_SESSION_STRING "
            "(or TG_DISCOVERY_* equivalents) are required"
        )

    proxy = None
    proxy_host = (os.getenv("TG_PROXY_HOST") or "").strip()
    proxy_port = (os.getenv("TG_PROXY_PORT") or "").strip()
    if proxy_host and proxy_port.isdigit() and int(proxy_port) > 0:
        if socks is None:
            raise RuntimeError("PySocks is required when Telegram proxy settings are configured")
        proxy = (
            socks.SOCKS5,
            proxy_host,
            int(proxy_port),
            os.getenv("TG_PROXY_RDNS", "true").lower() not in {"0", "false", "no"},
            os.getenv("TG_PROXY_USER") or None,
            os.getenv("TG_PROXY_PASS") or None,
        )

    cutoff = effective_cutoff(args)
    max_messages = max(1, args.max_messages)
    per_query_limit = max(1, args.per_query_limit)
    max_configs = max(1, args.max_configs)
    timeout_seconds = max(10, args.timeout_seconds)

    client = TelegramClient(
        StringSession(session_string),
        api_id,
        api_hash,
        proxy=proxy,
        connection_retries=1,
        request_retries=1,
        auto_reconnect=False,
        timeout=15,
    )

    started = time.monotonic()
    raw_hits = 0
    unique_messages = 0
    duplicate_messages = 0
    old_messages = 0
    eligible_messages = 0
    candidate_messages = 0
    candidates = []
    seen_message_ids = set()
    seen_config_hashes = set()
    query_stats = []
    stop_reason = "all search terms exhausted"
    flood_wait_seconds = None

    async def scan():
        nonlocal raw_hits, unique_messages, duplicate_messages
        nonlocal old_messages, eligible_messages, candidate_messages, stop_reason

        await client.connect()
        if not await client.is_user_authorized():
            raise RuntimeError("MTProto session is not authorized")

        with tempfile.TemporaryDirectory(prefix="gmvpn-tg-") as temp_dir:
            for term in SEARCH_TERMS:
                if unique_messages >= max_messages or len(candidates) >= max_configs:
                    stop_reason = "global safety/config limit reached"
                    break

                term_raw = 0
                term_unique = 0
                term_candidates = 0
                # Read a bounded multiple of the per-term quota so duplicate
                # messages seen under other terms do not immediately exhaust it.
                raw_query_cap = per_query_limit * 3
                async for message in client.iter_messages(
                    None,
                    search=term,
                    limit=raw_query_cap,
                ):
                    raw_hits += 1
                    term_raw += 1
                    message_id = getattr(message, "id", None)
                    if message_id is None:
                        continue
                    # Telegram message IDs are scoped to a peer/channel.
                    message_key = _message_key(message)
                    if message_key in seen_message_ids:
                        duplicate_messages += 1
                        continue

                    seen_message_ids.add(message_key)
                    unique_messages += 1
                    term_unique += 1
                    if unique_messages >= max_messages and term != SEARCH_TERMS[-1]:
                        # Process this message, then stop before requesting more.
                        pass

                    message_date = getattr(message, "date", None)
                    if message_date is None:
                        continue
                    if message_date.tzinfo is None:
                        message_date = message_date.replace(tzinfo=timezone.utc)
                    message_date = message_date.astimezone(timezone.utc)

                    if message_date < cutoff:
                        old_messages += 1
                        # Old posts count against this term's quota too; otherwise
                        # a term with only stale results could consume the global
                        # message budget and starve every later protocol search.
                        if term_unique >= per_query_limit:
                            break
                        continue

                    eligible_messages += 1
                    chat = getattr(message, "chat", None)
                    username = getattr(chat, "username", None)
                    chat_id = getattr(chat, "id", None) or getattr(message, "chat_id", None)
                    source = f"telegram-global:{username or chat_id or 'unknown'}"

                    message_had_candidate = False
                    async for text_chunk in _message_texts(message, temp_dir):
                        for row in extract_candidates(
                            text_chunk, source, message_id, message_date
                        ):
                            if row[1] in seen_config_hashes:
                                continue
                            seen_config_hashes.add(row[1])
                            candidates.append(row)
                            term_candidates += 1
                            message_had_candidate = True
                            if len(candidates) >= max_configs:
                                stop_reason = "config limit reached"
                                break
                        if len(candidates) >= max_configs:
                            break

                    if message_had_candidate:
                        candidate_messages += 1

                    if len(candidates) >= max_configs:
                        break
                    if term_unique >= per_query_limit:
                        break
                    if unique_messages >= max_messages:
                        stop_reason = "global unique-message limit reached"
                        break

                query_stats.append(
                    f"{term!r}:raw={term_raw},unique={term_unique},configs={term_candidates}"
                )
                if len(candidates) >= max_configs or unique_messages >= max_messages:
                    break

    try:
        try:
            await asyncio.wait_for(scan(), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            stop_reason = "timeout reached"
        except FloodWaitError as exc:
            flood_wait_seconds = int(exc.seconds)
            stop_reason = "Telegram FloodWait; safely deferred"
            print(f"RATE_LIMIT wait_seconds={flood_wait_seconds}", flush=True)

        print(
            "DISCOVERY "
            f"mode={args.mode} raw_hits={raw_hits} unique_messages={unique_messages} "
            f"duplicate_messages={duplicate_messages} old_messages={old_messages} "
            f"eligible_messages={eligible_messages} candidate_messages={candidate_messages} "
            f"candidates={len(candidates)} elapsed={time.monotonic()-started:.1f}s "
            f"stop_reason={stop_reason} cutoff={cutoff.isoformat()} "
            f"per_query_limit={per_query_limit} max_messages={max_messages}",
            flush=True,
        )
        for stat in query_stats:
            print(f"DISCOVERY_QUERY {stat}", flush=True)

        if args.dry_run:
            for link, _, protocol, source, message_id, message_date in candidates:
                print(
                    f"CANDIDATE protocol={protocol} source={source} "
                    f"message_id={message_id} date={message_date.isoformat()} link={link}",
                    flush=True,
                )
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
        already_present = 0
        batch_seen_links = set()
        batch_seen_semantic = set()
        for row in candidates:
            semantic_hash = calculate_dedup_hash(row[0])
            if (
                row[1] in existing_links
                or (semantic_hash and semantic_hash in existing_dedup)
                or row[1] in batch_seen_links
                or (semantic_hash and semantic_hash in batch_seen_semantic)
            ):
                already_present += 1
                continue
            batch_seen_links.add(row[1])
            if semantic_hash:
                batch_seen_semantic.add(semantic_hash)
            fresh.append(row)

        if fresh:
            database.batch_insert_configs(fresh)

        print(
            f"INGEST inserted={len(fresh)} already_present={already_present} "
            f"candidate_total={len(candidates)}",
            flush=True,
        )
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
