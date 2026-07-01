#!/usr/bin/env python3
"""
Config Collector Bot v2.3
──────────────────────────────────────────────────────────────────────────────
Production-ready V2Ray/VPN proxy configuration distribution Telegram bot.
Deployable on Railway.com (no Docker required — pure Python process).

Changes from v2.1  →  v2.2 (Railway hardening):
  [22] ENV-VAR: All 8 required config keys fetched via os.environ.get()
  [23] Memory cap raised to 70 MB for base64 decode (was 2 MB)
  [24] Async DNS: replaced blocking socket.gethostbyname with aiodns resolver
  [25] SQL Injection fix: set_user_pref uses dispatch dict, not f-string
  [26] Group silence: bot ignores groups unless @mentioned or replied-to

Changes from v2.2  →  v2.3 (Production concurrency & stability):
  [27] DB Write Queue: increment_usage + touch_user now enqueue into an
       asyncio.Queue drained by a single background worker — eliminates
       sqlite3.OperationalError: database is locked under concurrent load.
       PRAGMA busy_timeout=5000 added as an extra safety net.
  [28] DNS TTL cache: AsyncDNSResolver now uses expiry timestamps (TTL=1h)
       instead of a plain dict. LRU-style eviction (drop oldest 25%) when
       the 16 384-entry cap is hit. Prevents stale IPs and cache bypass.
  [29] OOM-safe base64 decode: replaced "".join(raw.split()) with
       str.translate() — eliminates the 400-800 MB RAM spike that could
       OOM-kill the Railway process when processing 70 MB subscription blobs.
  [30] FloodWait broadcast: admin_broadcast now catches telegram.error.RetryAfter,
       sleeps exactly retry_after seconds, and retries once before marking
       a delivery as failed.
  [31] Group message filter: user_message_count_handler is now restricted to
       filters.ChatType.PRIVATE at the PTB registration level — group text
       messages are dropped by PTB before scheduling the coroutine at all.
"""

import io
import os
import re
import json
import time
import base64
import random
import logging
import asyncio
import aiodns
import aiohttp
import geoip2.database
from datetime import datetime, timezone
from urllib.parse import urlparse
from tenacity import retry, stop_after_attempt, wait_exponential
from zoneinfo import ZoneInfo
import aiosqlite

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.error import BadRequest, TelegramError
from telegram.ext import (
    Application,
    ApplicationHandlerStop,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)


# ══════════════════════════════════════════════════════════════════════════════
# LOGGING
# ══════════════════════════════════════════════════════════════════════════════
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
    handlers=[logging.StreamHandler()],
)
logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION  — Fix [22]: every key via os.environ.get() with sane defaults
# ══════════════════════════════════════════════════════════════════════════════
class Config:
    """
    All settings are loaded from environment variables with safe defaults.

    Required at runtime (bot will refuse to start without these):
        BOT_TOKEN   — Telegram Bot API token from @BotFather
        ADMIN_ID    — Integer Telegram user ID of the admin account

    Optional with sensible defaults:
        CHANNEL_ID                — target channel username / chat-id for auto-posts
        MAX_DAILY_REQUESTS        — per-user request quota per day          (default: 5)
        MAX_CONFIGS_PER_REQUEST   — hard cap on one delivery                (default: 500)
        CACHE_REFRESH_INTERVAL    — seconds between background cache reload (default: 1200)
        CHANNEL_POST_INTERVAL     — seconds between automatic channel posts (default: 300)
        DISABLE_SSL_VERIFY        — set "true" only for self-signed sources  (default: false)
    """

    # ── Required ──────────────────────────────────────────────────────────────
    BOT_TOKEN:  str = os.environ.get("BOT_TOKEN",  "")
    ADMIN_ID:   int = int(os.environ.get("ADMIN_ID", "0") or "0")

    # ── Channel ───────────────────────────────────────────────────────────────
    CHANNEL_ID: str = os.environ.get("CHANNEL_ID", "")

    # ── Rate limiting ─────────────────────────────────────────────────────────
    MAX_DAILY_REQUESTS:      int = int(os.environ.get("MAX_DAILY_REQUESTS",      "5"))
    MAX_DAILY_CONFIGS:       int = int(os.environ.get("MAX_DAILY_CONFIGS",       "50"))
    MAX_CONFIGS_PER_REQUEST: int = int(os.environ.get("MAX_CONFIGS_PER_REQUEST", "500"))
    CHANNEL_POST_COUNT:      int = int(os.environ.get("CHANNEL_POST_COUNT",      "10"))

    # ── Timing (seconds) ──────────────────────────────────────────────────────
    CACHE_REFRESH_INTERVAL:  int = int(os.environ.get("CACHE_REFRESH_INTERVAL",  "1200"))
    CHANNEL_POST_INTERVAL:   int = int(os.environ.get("CHANNEL_POST_INTERVAL",   "300"))

    # ── Channel auto-post filter ──────────────────────────────────────────────
    CHANNEL_FILTER_PROTOCOL: str = os.environ.get("CHANNEL_FILTER_PROTOCOL", "VLESS").upper()
    CHANNEL_FILTER_COUNTRIES: list = [
        c.strip().lower()
        for c in os.environ.get("CHANNEL_FILTER_COUNTRIES", "de,nl,fi,se,fr,gb,us,ca").split(",")
        if c.strip()
    ]

    # ── Paths ─────────────────────────────────────────────────────────────────
    GEOIP_DB_PATH: str = os.environ.get("GEOIP_DB_PATH", "GeoLite2-Country.mmdb")
    DB_PATH:       str = os.environ.get("DB_PATH",       "bot_database.db")

    # ── HTTP fetch tuning ─────────────────────────────────────────────────────
    FETCH_TIMEOUT:        int  = int(os.environ.get("FETCH_TIMEOUT",        "15"))
    MAX_CONCURRENT_FETCHES: int = int(os.environ.get("MAX_CONCURRENT_FETCHES", "10"))

    # Fix [22]: DISABLE_SSL_VERIFY explicitly fetched via os.environ.get()
    DISABLE_SSL_VERIFY: bool = os.environ.get("DISABLE_SSL_VERIFY", "false").lower() == "true"

    @classmethod
    def validate(cls) -> None:
        errors = []
        if not cls.BOT_TOKEN:
            errors.append("BOT_TOKEN")
        if not cls.ADMIN_ID:
            errors.append("ADMIN_ID (integer Telegram user ID)")
        if errors:
            msg = f"Missing required environment variables: {', '.join(errors)}"
            logger.critical(f"❌ {msg}")
            raise ValueError(msg)
        logger.info("✅ Configuration validated.")
        if cls.DISABLE_SSL_VERIFY:
            logger.warning("⚠️  DISABLE_SSL_VERIFY=true — TLS certificate verification is OFF.")


# ══════════════════════════════════════════════════════════════════════════════
# DEFAULT SOURCES
# ══════════════════════════════════════════════════════════════════════════════
DEFAULT_SOURCES: list = [
    "https://sub.whitedns.shop/sub/base64.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS+All_RUS.txt",
    "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/FRAGMENT",
    "https://raw.githubusercontent.com/ShadowException/VPN/refs/heads/main/configs/VPN-cat",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub3.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/V2Ray-Config-By-EbraSha.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/subscriptions/all.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://mifa.world/ss",
    "https://mifa.world/trojan",
    "https://mifa.world/hysteria",
    "https://mifa.world/other",
    "https://mifa.world/vmess",
    "https://mifa.world/vless",
    "https://raw.githubusercontent.com/pytimusprime/FreeV2ray/refs/heads/main/all_servers.txt",
    "https://raw.githubusercontent.com/ThomasJasperthecat/sub/main/sublist1.txt",
    "https://raw.githubusercontent.com/masir-sefid/Sub/main/@Masir_Sefid.txt",
    "https://raw.githubusercontent.com/masir-sefid/Sub/main/Telegram-Channel-@Masir_Sefid.txt",
    "https://raw.githubusercontent.com/AmyraxVPN-Main/AmyraxVPN/refs/heads/main/AmyraxVPN.txt",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/refs/heads/main/mix/sub.html",
    "https://raw.githubusercontent.com/MahsaNetConfigTopic/config/refs/heads/main/xray_final.txt",
    "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/refs/heads/main/Configs/Lite-DukeMehdi-Configs.txt",
    "https://raw.githubusercontent.com/DukeMehdi/FreeList-V2ray-Configs/refs/heads/main/Configs/VLESS-DukeMehdi-Configs.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/mix.txt",
    "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/refs/heads/main/configs/proxy_configs.txt",
    "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/refs/heads/main/configs/proxy_configs_tested.txt",
    "https://raw.githubusercontent.com/zieng2/wl/refs/heads/main/vless_universal.txt",
    "https://raw.githubusercontent.com/10ium/HiN-VPN/main/subscription/normal/trojan",
    "https://raw.githubusercontent.com/10ium/telegram-configs-collector/main/countries/us/mixed",
    "https://raw.githubusercontent.com/10ium/telegram-configs-collector/main/countries/jp/mixed",
]


# ══════════════════════════════════════════════════════════════════════════════
# COUNTRY MAP
# ══════════════════════════════════════════════════════════════════════════════
COUNTRY_MAP: dict = {
    "de": ("🇩🇪", "آلمان"),     "nl": ("🇳🇱", "هلند"),       "fi": ("🇫🇮", "فنلاند"),
    "se": ("🇸🇪", "سوئد"),     "fr": ("🇫🇷", "فرانسه"),     "gb": ("🇬🇧", "انگلستان"),
    "us": ("🇺🇸", "آمریکا"),    "ca": ("🇨🇦", "کانادا"),     "jp": ("🇯🇵", "ژاپن"),
    "sg": ("🇸🇬", "سنگاپور"),  "ru": ("🇷🇺", "روسیه"),      "ua": ("🇺🇦", "اوکراین"),
    "br": ("🇧🇷", "برزیل"),    "au": ("🇦🇺", "استرالیا"),   "in": ("🇮🇳", "هند"),
    "kr": ("🇰🇷", "کره جنوبی"), "tr": ("🇹🇷", "ترکیه"),    "at": ("🇦🇹", "اتریش"),
    "ch": ("🇨🇭", "سوئیس"),    "pl": ("🇵🇱", "لهستان"),     "cz": ("🇨🇿", "چک"),
    "ro": ("🇷🇴", "رومانی"),    "hu": ("🇭🇺", "مجارستان"),   "lt": ("🇱🇹", "لیتوانی"),
}

_UNKNOWN_COUNTRY = ("🏳️", "نامشخص")


def country_display(code: str) -> str:
    """Safe country display string. Never raises KeyError."""
    if code == "ALL":
        return "همه لوکیشن‌ها 🌍"
    flag, name = COUNTRY_MAP.get(code, _UNKNOWN_COUNTRY)
    return f"{name} {flag}"


# ══════════════════════════════════════════════════════════════════════════════
# DATABASE
# ══════════════════════════════════════════════════════════════════════════════
class DatabaseManager:
    """
    All async SQLite operations via aiosqlite — single persistent connection.

    Fix [27] — DB Write Queue (prevents "database is locked" under load):
      SQLite is single-writer. Under high concurrency the scraper cron job
      holds a write transaction while user requests also try to write
      (increment_usage, touch_user). This produces sqlite3.OperationalError.

      Solution: ALL fast user-triggered writes go through _write_queue, a
      FIFO asyncio.Queue drained by a single background worker (_write_worker).
      The worker is the ONLY coroutine that calls db.commit() for these ops,
      so concurrent user requests never contend on SQLite locks.

      Heavy admin writes (init_db, reload, ban/unban, source management) still
      run directly — they are infrequent and already serialised by caller logic.
    """

    _conn: "aiosqlite.Connection | None" = None
    _write_queue: "asyncio.Queue | None" = None
    _worker_task: "asyncio.Task | None" = None

    @classmethod
    async def get_conn(cls) -> "aiosqlite.Connection":
        if cls._conn is None:
            cls._conn = await aiosqlite.connect(Config.DB_PATH)
            await cls._conn.execute("PRAGMA journal_mode=WAL")
            await cls._conn.execute("PRAGMA synchronous=NORMAL")
            await cls._conn.execute("PRAGMA cache_size=-8000")  # 8 MB page cache
            await cls._conn.execute("PRAGMA busy_timeout=5000") # wait 5s on lock
            cls._conn.row_factory = aiosqlite.Row
        return cls._conn

    # ── Write Queue — Fix [27] ────────────────────────────────────────────────

    @classmethod
    def _get_write_queue(cls) -> "asyncio.Queue":
        if cls._write_queue is None:
            cls._write_queue = asyncio.Queue(maxsize=4096)
        return cls._write_queue

    @classmethod
    async def start_write_worker(cls) -> None:
        """
        Launch the background write-worker task.
        Must be called once from post_init (inside the running event loop).
        """
        cls._worker_task = asyncio.create_task(cls._write_worker(), name="db-write-worker")
        logger.info("⚙️  DB write-worker started.")

    @classmethod
    async def _write_worker(cls) -> None:
        """
        Drain the write queue in a single coroutine — guarantees serialised
        writes so SQLite never sees two concurrent writers.

        Batching strategy: drain up to 50 items per commit cycle to avoid
        holding a write-lock for too long (which would block read queries).
        """
        q = cls._get_write_queue()
        BATCH = 50
        while True:
            # Block until at least one item is ready
            first = await q.get()
            batch = [first]
            # Drain up to BATCH-1 more items without blocking
            for _ in range(BATCH - 1):
                try:
                    batch.append(q.get_nowait())
                except asyncio.QueueEmpty:
                    break

            db = await cls.get_conn()
            try:
                for sql, params in batch:
                    await db.execute(sql, params)
                await db.commit()
            except Exception as exc:
                logger.error(f"DB write-worker error: {exc}", exc_info=True)
                try:
                    await db.rollback()
                except Exception:
                    pass
            finally:
                for _ in batch:
                    q.task_done()

    @classmethod
    def _enqueue(cls, sql: str, params: tuple) -> None:
        """
        Fire-and-forget write: put an (sql, params) tuple on the queue.
        Never blocks the caller. Drops the write with a warning if the queue
        is full (4096 items = the bot is under extreme load).
        """
        q = cls._get_write_queue()
        try:
            q.put_nowait((sql, params))
        except asyncio.QueueFull:
            logger.warning(f"DB write queue full — dropping write: {sql[:60]}")

    @staticmethod
    async def init_db() -> None:
        db = await DatabaseManager.get_conn()
        await db.execute("""
            CREATE TABLE IF NOT EXISTS prefs (
                user_id        INTEGER PRIMARY KEY,
                protocol       TEXT    NOT NULL DEFAULT 'ALL',
                country        TEXT    NOT NULL DEFAULT 'ALL',
                awaiting_count INTEGER NOT NULL DEFAULT 0,
                username       TEXT,
                first_seen     TEXT,
                last_seen      TEXT
            )
        """)
        for col, decl in (
            ("username",   "TEXT"),
            ("first_seen", "TEXT"),
            ("last_seen",  "TEXT"),
        ):
            try:
                await db.execute(f"ALTER TABLE prefs ADD COLUMN {col} {decl}")
            except Exception:
                pass  # column already exists

        await db.execute("""
            CREATE TABLE IF NOT EXISTS sources (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                url            TEXT    UNIQUE NOT NULL,
                enabled        INTEGER NOT NULL DEFAULT 1,
                fail_count     INTEGER NOT NULL DEFAULT 0,
                last_fail_time REAL    NOT NULL DEFAULT 0
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS daily_usage (
                user_id          INTEGER NOT NULL,
                date             TEXT    NOT NULL,
                requests_count   INTEGER NOT NULL DEFAULT 0,
                configs_received INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, date)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS banned_users (
                user_id    INTEGER PRIMARY KEY,
                banned_at  TEXT NOT NULL,
                reason     TEXT
            )
        """)
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_daily_usage "
            "ON daily_usage(user_id, date)"
        )
        await db.commit()
        logger.info("⚙️  Database initialised.")

    @staticmethod
    async def populate_default_sources() -> None:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT COUNT(*) FROM sources") as cur:
            count = (await cur.fetchone())[0]
        if count == 0:
            logger.info("📥 Inserting default sources...")
            await db.executemany(
                "INSERT OR IGNORE INTO sources (url, enabled) VALUES (?, 1)",
                [(url,) for url in DEFAULT_SOURCES],
            )
            await db.commit()
            logger.info(f"✅ {len(DEFAULT_SOURCES)} default sources inserted.")

    # ── User preferences ──────────────────────────────────────────────────────

    @staticmethod
    async def get_user_prefs(user_id: int) -> dict:
        db = await DatabaseManager.get_conn()
        await db.execute(
            "INSERT OR IGNORE INTO prefs (user_id) VALUES (?)", (user_id,)
        )
        await db.commit()
        async with db.execute(
            "SELECT protocol, country, awaiting_count "
            "FROM prefs WHERE user_id = ?",
            (user_id,),
        ) as cur:
            row = await cur.fetchone()
            return {
                "protocol":      row[0],
                "country":       row[1],
                "awaiting_count": bool(row[2]),
            }

    @staticmethod
    async def set_user_pref(user_id: int, key: str, value) -> None:
        """
        UPSERT a single preference field.

        Fix [25] — SQL Injection hardening:
          The column name is validated against a strict allowlist AND looked
          up in a dispatch dict so the column identifier NEVER enters the
          query via string formatting.  The old code used
            f"UPDATE prefs SET {key} = ?"
          which, while protected by the allowlist check, still interpolated
          an application-controlled string directly into SQL.  The new
          approach uses a pre-built dict of literal SQL strings — if the key
          somehow bypassed the allowlist, the dict lookup raises KeyError
          before the query is built.
        """
        # Strict allowlist — only these three columns may be updated via this method
        _COLUMN_SQL: dict = {
            "protocol":      "UPDATE prefs SET protocol      = ? WHERE user_id = ?",
            "country":       "UPDATE prefs SET country       = ? WHERE user_id = ?",
            "awaiting_count": "UPDATE prefs SET awaiting_count = ? WHERE user_id = ?",
        }
        if key not in _COLUMN_SQL:
            raise ValueError(f"Invalid preference key: '{key}'")

        db_value = (1 if value else 0) if key == "awaiting_count" else value

        db = await DatabaseManager.get_conn()
        await db.execute(
            "INSERT OR IGNORE INTO prefs (user_id) VALUES (?)", (user_id,)
        )
        await db.execute(_COLUMN_SQL[key], (db_value, user_id))
        await db.commit()

    # ── Rate limiting ─────────────────────────────────────────────────────────

    @staticmethod
    async def check_rate_limit(user_id: int) -> tuple:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT requests_count, configs_received "
            "FROM daily_usage WHERE user_id = ? AND date = ?",
            (user_id, today),
        ) as cur:
            row = await cur.fetchone()
            return (row[0], row[1]) if row else (0, 0)

    @staticmethod
    async def increment_usage(user_id: int, configs_count: int) -> None:
        """
        Fix [27]: enqueue instead of direct write — never blocks on DB lock.
        The UPSERT is atomic at the SQLite level; the worker serialises commits.
        """
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        DatabaseManager._enqueue(
            """
            INSERT INTO daily_usage (user_id, date, requests_count, configs_received)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(user_id, date) DO UPDATE SET
                requests_count   = requests_count   + 1,
                configs_received = configs_received + ?
            """,
            (user_id, today, configs_count, configs_count),
        )

    @staticmethod
    async def touch_user(user_id: int, username: "str | None") -> None:
        """
        Fix [27]: enqueue both writes so they are batched by the write-worker.
        The INSERT OR IGNORE + UPDATE pair is safe to batch because they target
        the same user_id row — the worker processes them in FIFO order.
        """
        now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        DatabaseManager._enqueue(
            "INSERT OR IGNORE INTO prefs (user_id, first_seen) VALUES (?, ?)",
            (user_id, now_iso),
        )
        DatabaseManager._enqueue(
            "UPDATE prefs SET username = ?, last_seen = ?, "
            "first_seen = COALESCE(first_seen, ?) WHERE user_id = ?",
            (username, now_iso, now_iso, user_id),
        )

    @staticmethod
    async def count_total_users() -> int:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT COUNT(*) FROM prefs") as cur:
            return (await cur.fetchone())[0]

    @staticmethod
    async def get_recent_active_users(limit: int = 5) -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT user_id, username, last_seen FROM prefs "
            "WHERE last_seen IS NOT NULL "
            "ORDER BY last_seen DESC LIMIT ?",
            (limit,),
        ) as cur:
            return await cur.fetchall()

    @staticmethod
    async def get_all_user_ids() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute("SELECT user_id FROM prefs") as cur:
            rows = await cur.fetchall()
            return [r[0] for r in rows]

    # ── Ban management ────────────────────────────────────────────────────────

    @staticmethod
    async def ban_user(user_id: int, reason: str = "") -> None:
        now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = await DatabaseManager.get_conn()
        await db.execute(
            "INSERT OR REPLACE INTO banned_users (user_id, banned_at, reason) "
            "VALUES (?, ?, ?)",
            (user_id, now_iso, reason),
        )
        await db.commit()

    @staticmethod
    async def unban_user(user_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT user_id FROM banned_users WHERE user_id = ?", (user_id,)
        ) as cur:
            if not await cur.fetchone():
                return False
        await db.execute("DELETE FROM banned_users WHERE user_id = ?", (user_id,))
        await db.commit()
        return True

    @staticmethod
    async def is_banned(user_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT 1 FROM banned_users WHERE user_id = ?", (user_id,)
        ) as cur:
            return (await cur.fetchone()) is not None

    @staticmethod
    async def get_banned_users() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT user_id, banned_at, reason FROM banned_users ORDER BY banned_at DESC"
        ) as cur:
            return await cur.fetchall()

    # ── Source management ─────────────────────────────────────────────────────

    @staticmethod
    async def add_source(url: str) -> bool:
        try:
            db = await DatabaseManager.get_conn()
            await db.execute(
                "INSERT INTO sources (url, enabled) VALUES (?, 1)", (url,)
            )
            await db.commit()
            return True
        except Exception as exc:
            logger.warning(f"Could not add source [{url}]: {exc}")
            return False

    @staticmethod
    async def remove_source(source_id: int) -> bool:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT id FROM sources WHERE id = ?", (source_id,)
        ) as cur:
            if not await cur.fetchone():
                return False
        await db.execute("DELETE FROM sources WHERE id = ?", (source_id,))
        await db.commit()
        return True

    @staticmethod
    async def get_all_sources() -> list:
        db = await DatabaseManager.get_conn()
        async with db.execute(
            "SELECT id, url, enabled, fail_count, last_fail_time "
            "FROM sources ORDER BY id"
        ) as cur:
            return await cur.fetchall()

    @staticmethod
    async def update_source_status(url: str, failed: bool) -> None:
        db = await DatabaseManager.get_conn()
        if failed:
            await db.execute(
                "UPDATE sources SET fail_count = fail_count + 1, "
                "last_fail_time = ? WHERE url = ?",
                (time.time(), url),
            )
            await db.execute(
                "UPDATE sources SET enabled = 0 "
                "WHERE url = ? AND fail_count >= 3",
                (url,),
            )
        else:
            await db.execute(
                "UPDATE sources SET fail_count = 0, last_fail_time = 0, "
                "enabled = 1 WHERE url = ?",
                (url,),
            )
        await db.commit()

    @staticmethod
    async def reenable_cooled_sources(cooldown_sec: int = 1800) -> None:
        threshold = time.time() - cooldown_sec
        db = await DatabaseManager.get_conn()
        await db.execute(
            "UPDATE sources SET enabled = 1, fail_count = 0 "
            "WHERE enabled = 0 AND last_fail_time < ?",
            (threshold,),
        )
        await db.commit()


# ══════════════════════════════════════════════════════════════════════════════
# ASYNC DNS RESOLVER  — Fix [24] + Fix [28]
# ══════════════════════════════════════════════════════════════════════════════
class AsyncDNSResolver:
    """
    Thin wrapper around aiodns.DNSResolver with a TTL-based cache.

    Fix [24]: uses aiodns (c-ares) — fully non-blocking, no thread-pool slots.

    Fix [28] — TTL cache replaces unbounded plain dict:
      The old dict grew without eviction: once full (16 384 entries) new
      hostnames were never cached, forcing a live DNS query on every request.
      Worse, stale entries lived forever — VPN server IPs rotate frequently.

      New design:
        _cache  : dict[hostname, (ip_str, expiry_timestamp)]
        _TTL    : 3 600 s (1 hour) — balances freshness vs query frequency
        _MAX    : 16 384 entries hard cap with LRU-style eviction (drop oldest
                  25 % when cap is hit, preserving the freshest entries)
    """

    _resolver: "aiodns.DNSResolver | None" = None
    _cache: dict = {}       # hostname → (ip, expires_at)
    _TTL    = 3_600         # seconds before a cached entry is considered stale
    _MAX    = 16_384        # hard entry cap

    @classmethod
    def _get_resolver(cls) -> "aiodns.DNSResolver":
        if cls._resolver is None:
            cls._resolver = aiodns.DNSResolver()
        return cls._resolver

    @classmethod
    def _evict(cls) -> None:
        """Drop the oldest 25 % of entries when the cache is at capacity."""
        if len(cls._cache) < cls._MAX:
            return
        # Sort by expiry ascending (oldest first) and remove the first quarter
        evict_count = cls._MAX // 4
        oldest_keys = sorted(cls._cache, key=lambda k: cls._cache[k][1])[:evict_count]
        for k in oldest_keys:
            del cls._cache[k]

    @classmethod
    async def resolve(cls, hostname: str) -> "str | None":
        """
        Resolve hostname → first A-record IP.
        Returns None on any error (NXDOMAIN, timeout, etc.).
        Cache hit: returns immediately if entry is still within TTL.
        Cache miss or stale: performs live DNS query, updates cache.
        """
        now = time.monotonic()
        entry = cls._cache.get(hostname)
        if entry and now < entry[1]:          # valid TTL hit
            return entry[0]

        try:
            resolver = cls._get_resolver()
            result = await asyncio.wait_for(
                resolver.query(hostname, "A"), timeout=5.0
            )
            if result:
                ip = result[0].host
                cls._evict()                  # make room if needed
                cls._cache[hostname] = (ip, now + cls._TTL)
                return ip
        except Exception:
            pass
        return None


# ══════════════════════════════════════════════════════════════════════════════
# COUNTRY DETECTION
# ══════════════════════════════════════════════════════════════════════════════
class CountryDetector:
    """
    GeoIP-based country detection with string-matching fallback.

    Fix [24]: _resolve_hostname_sync (which used blocking socket.gethostbyname)
    has been replaced with an async path that calls AsyncDNSResolver.resolve().
    The old lru_cache on the sync helper is gone — caching is now handled
    inside AsyncDNSResolver itself.
    """

    _reader: "geoip2.database.Reader | None" = None
    _IP_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

    @classmethod
    def initialize(cls) -> None:
        """Load GeoIP DB once at startup. Safe if the file is absent."""
        if os.path.exists(Config.GEOIP_DB_PATH):
            try:
                cls._reader = geoip2.database.Reader(Config.GEOIP_DB_PATH)
                logger.info("🎯 GeoIP database loaded.")
            except Exception as exc:
                logger.warning(f"⚠️  GeoIP load failed: {exc}. String-fallback active.")
        else:
            logger.warning(
                f"⚠️  GeoIP DB not found at '{Config.GEOIP_DB_PATH}'. "
                "Country filtering will rely on hostname/remark string-matching only."
            )

    @classmethod
    def _is_ip(cls, token: str) -> bool:
        m = cls._IP_RE.match(token)
        if not m:
            return False
        return all(0 <= int(octet) <= 255 for octet in m.groups())

    @classmethod
    def _lookup_ip(cls, ip: str) -> str:
        """Direct IP → country via GeoIP. No DNS involved."""
        if not cls._reader:
            return "ALL"
        try:
            code = cls._reader.country(ip).country.iso_code
            if code and code.lower() in COUNTRY_MAP:
                return code.lower()
        except Exception:
            pass
        return "ALL"

    @classmethod
    async def _resolve_and_lookup(cls, hostname: str) -> str:
        """
        Fix [24]: Async hostname → country code.
          1. Subdomain/string hint first (cheap, no network).
          2. aiodns.resolve() → GeoIP lookup (non-blocking).
        """
        if not hostname:
            return "ALL"

        h = hostname.lower()
        for code in COUNTRY_MAP:
            if f".{code}." in h or h.startswith(f"{code}.") or h.endswith(f".{code}"):
                return code

        if cls._reader:
            ip = await AsyncDNSResolver.resolve(hostname)
            if ip:
                return cls._lookup_ip(ip)

        return "ALL"

    @classmethod
    async def detect_from_hostname_or_ip(cls, token: str) -> str:
        if not token:
            return "ALL"
        try:
            if cls._is_ip(token):
                return cls._lookup_ip(token)
            return await cls._resolve_and_lookup(token)
        except Exception:
            return "ALL"

    @classmethod
    async def detect_from_config(cls, config_str: str) -> str:
        search = config_str.lower()

        vmess_add = ""
        if search.startswith("vmess://"):
            try:
                b64 = config_str[8:].strip()
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                data = json.loads(
                    base64.b64decode(b64).decode("utf-8", errors="ignore")
                )
                vmess_add = str(data.get("add", "")).strip()
                search += " " + vmess_add.lower()
                search += " " + str(data.get("ps", "")).lower()
            except Exception:
                pass

        for code, (_, name) in COUNTRY_MAP.items():
            if name.lower() in search or f"-{code}" in search or f"_{code}" in search:
                return code

        if vmess_add:
            return await cls.detect_from_hostname_or_ip(vmess_add)

        m = re.search(r"@([^:/@\s]+)", config_str)
        if m:
            return await cls.detect_from_hostname_or_ip(m.group(1))

        return "ALL"


# ══════════════════════════════════════════════════════════════════════════════
# CONFIG VALIDATOR
# ══════════════════════════════════════════════════════════════════════════════
class ConfigValidator:
    """Validates raw proxy config strings before caching."""

    @staticmethod
    def is_valid(config_str: str) -> bool:
        s = config_str.strip()
        if not s or len(s) > 2048:
            return False
        lower = s.lower()
        try:
            if lower.startswith(("vless://", "trojan://", "tuic://")):
                return "@" in s and ":" in s

            if lower.startswith("vmess://"):
                b64 = s[8:].strip()
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                data = json.loads(
                    base64.b64decode(b64).decode("utf-8", errors="ignore")
                )
                return bool(data.get("add") and data.get("port"))

            if lower.startswith("ss://"):
                return "@" in s or ":" in s

            if lower.startswith(("hysteria2://", "hy2://")):
                return "@" in s

            if lower.startswith(("wireguard://", "wg://")):
                return "@" in s or ":" in s

        except Exception:
            return False

        return False


# ══════════════════════════════════════════════════════════════════════════════
# SOURCE MANAGER
# ══════════════════════════════════════════════════════════════════════════════
class SourceManager:
    """Fetches, decodes, and parses proxy configs from remote sources."""

    _CONFIG_RE = re.compile(
        r"(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|wg)"
        r"://[^\s\n\r,\"'\]\[<>{}|\\^`]+",
        re.IGNORECASE,
    )
    _PROTO_ALIASES: dict = {"hy2": "hysteria2", "wg": "wireguard"}
    _semaphore: "asyncio.Semaphore | None" = None

    # Fix [23]: raised from 2 MB → 70 MB to handle large subscription files
    _MAX_B64_INPUT: int = 70 * 1024 * 1024  # 70 MB

    @classmethod
    def _get_semaphore(cls) -> asyncio.Semaphore:
        if cls._semaphore is None:
            cls._semaphore = asyncio.Semaphore(Config.MAX_CONCURRENT_FETCHES)
        return cls._semaphore

    @staticmethod
    def extract_configs(text: str) -> list:
        return SourceManager._CONFIG_RE.findall(text)

    # Translation table built once at class definition time — strips all
    # whitespace characters (\x20, \t, \n, \r, \x0b, \x0c) in a single
    # O(n) pass with zero intermediate list or extra string allocations.
    _WS_TABLE = str.maketrans("", "", " \t\n\r\x0b\x0c")

    @staticmethod
    def try_decode_base64(raw: str) -> str:
        """
        Try to base64-decode the whole text body.

        Fix [23]: cap at 70 MB.

        Fix [29] — OOM-safe whitespace stripping:
          The old code used  cleaned = "".join(raw.split())
          On a 70 MB string this allocates:
            • split()  → list of ~millions of substrings  (~300-500 MB RAM)
            • join()   → one new 70 MB string copy         (~70 MB RAM)
          Peak RSS during that one line: 400-800 MB → Railway OOM kill.

          str.translate() with a deletion table strips whitespace in a single
          O(n) scan and produces exactly ONE new string of ≤ original size.
          Peak additional RAM: ~70 MB (the output copy only). No intermediate
          list, no fragmentation, 5-10× faster on large inputs.
        """
        if len(raw) > SourceManager._MAX_B64_INPUT:
            return ""
        cleaned = raw.translate(SourceManager._WS_TABLE)
        if len(cleaned) < 20 or not re.match(r"^[A-Za-z0-9+/=_-]+$", cleaned):
            return ""
        cleaned += "=" * ((4 - len(cleaned) % 4) % 4)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                return fn(cleaned.encode()).decode("utf-8", errors="ignore")
            except Exception:
                continue
        return ""

    @staticmethod
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    async def _fetch(session: aiohttp.ClientSession, url: str) -> str:
        ssl_param = False if Config.DISABLE_SSL_VERIFY else None
        headers = {"User-Agent": "Mozilla/5.0 (compatible; ConfigBot/2.1)"}
        timeout = aiohttp.ClientTimeout(total=Config.FETCH_TIMEOUT)
        async with session.get(
            url, headers=headers, timeout=timeout, ssl=ssl_param
        ) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status}")
            return await resp.text()

    @classmethod
    async def process_source(cls, session: aiohttp.ClientSession, url: str) -> list:
        async with cls._get_semaphore():
            try:
                text = await SourceManager._fetch(session, url)
                raw_configs = cls.extract_configs(text)

                decoded = cls.try_decode_base64(text)
                if decoded:
                    raw_configs.extend(cls.extract_configs(decoded))

                results = []
                seen_local: set = set()

                for raw in raw_configs:
                    if raw in seen_local or not ConfigValidator.is_valid(raw):
                        continue
                    seen_local.add(raw)

                    proto = raw.split("://")[0].lower()
                    proto = cls._PROTO_ALIASES.get(proto, proto)
                    country = await CountryDetector.detect_from_config(raw)
                    results.append({"config": raw, "protocol": proto, "country": country})

                await DatabaseManager.update_source_status(url, failed=False)
                return results

            except Exception as exc:
                logger.warning(f"❌ Source failed [{url}]: {type(exc).__name__}: {exc}")
                await DatabaseManager.update_source_status(url, failed=True)
                return []


# ══════════════════════════════════════════════════════════════════════════════
# CACHE MANAGER
# ══════════════════════════════════════════════════════════════════════════════
class CacheManager:
    """In-memory config cache with async-safe reload."""

    _cache: list = []
    _last_update: str = "بروزرسانی نشده"
    is_loading: bool = True
    _lock: "asyncio.Lock | None" = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

    @classmethod
    async def reload(cls) -> int:
        cls.is_loading = True
        async with cls._get_lock():
            logger.info("🔄 Cache reload started...")
            try:
                await DatabaseManager.reenable_cooled_sources()
                sources = await DatabaseManager.get_all_sources()
                active_urls = [row[1] for row in sources if row[2] == 1]
                logger.info(f"📡 Fetching from {len(active_urls)} active sources...")

                new_cache: list = []
                seen: set = set()

                connector = aiohttp.TCPConnector(limit=Config.MAX_CONCURRENT_FETCHES)
                async with aiohttp.ClientSession(connector=connector) as session:
                    tasks = [
                        SourceManager.process_source(session, url)
                        for url in active_urls
                    ]
                    results = await asyncio.gather(*tasks, return_exceptions=True)

                for result in results:
                    if isinstance(result, BaseException):
                        continue
                    for item in result:
                        if item["config"] not in seen:
                            seen.add(item["config"])
                            new_cache.append(item)

                if new_cache:
                    cls._cache = new_cache
                    cls._last_update = datetime.now(ZoneInfo("Asia/Tehran")).strftime("%H:%M:%S")
                    logger.info(f"✅ Cache reloaded — {len(cls._cache)} configs.")
                else:
                    logger.warning("⚠️  Reload finished but no valid configs found.")

            except Exception as exc:
                logger.error(f"❌ Cache reload error: {exc}", exc_info=True)
            finally:
                cls.is_loading = False

        return len(cls._cache)

    @classmethod
    def get_filtered(cls, proto: str, country: str) -> list:
        result = cls._cache
        if proto != "ALL":
            result = [c for c in result if c["protocol"] == proto.lower()]
        if country != "ALL":
            result = [c for c in result if c["country"] == country.lower()]
        configs = [item["config"] for item in result]
        random.shuffle(configs)
        return configs

    @classmethod
    def get_channel_configs(cls) -> list:
        proto = Config.CHANNEL_FILTER_PROTOCOL.lower()
        countries = Config.CHANNEL_FILTER_COUNTRIES
        return [
            item["config"]
            for item in cls._cache
            if (proto == "all" or item["protocol"] == proto)
            and (not countries or item["country"] in countries)
        ]

    @classmethod
    def stats(cls) -> dict:
        protocols: dict = {}
        countries: dict = {}
        for item in cls._cache:
            protocols[item["protocol"]] = protocols.get(item["protocol"], 0) + 1
            countries[item["country"]]  = countries.get(item["country"],  0) + 1
        return {
            "total":       len(cls._cache),
            "last_update": cls._last_update,
            "protocols":   protocols,
            "countries":   countries,
        }


# ══════════════════════════════════════════════════════════════════════════════
# GROUP SILENCE HELPERS  — Fix [26]
# ══════════════════════════════════════════════════════════════════════════════
def _is_group_chat(update: Update) -> bool:
    """True for group, supergroup, or channel message types."""
    if update.effective_chat is None:
        return False
    return update.effective_chat.type in ("group", "supergroup", "channel")


def _bot_is_addressed(update: Update, bot_username: "str | None") -> bool:
    """
    Fix [26]: In a group the bot should only respond when:
      (a) The message is a direct reply to one of the bot's own messages, OR
      (b) The message explicitly @mentions the bot's username.
    This keeps the bot completely silent for all other group traffic.
    """
    msg = update.effective_message
    if msg is None:
        return False

    # (a) Reply to bot's own message
    if (
        msg.reply_to_message
        and msg.reply_to_message.from_user
        and bot_username
        and msg.reply_to_message.from_user.username == bot_username
    ):
        return True

    # (b) @mention in text
    if bot_username and msg.text and f"@{bot_username}" in msg.text:
        return True
    if bot_username and msg.caption and f"@{bot_username}" in msg.caption:
        return True

    return False


def _reply_kwargs(update: Update, in_group: bool) -> dict:
    """
    Fix [26]: Build reply kwargs.
    In groups, always set reply_to_message_id to anchor the reply to the
    original message so the response is clearly directed at the requester.
    """
    if in_group and update.effective_message:
        return {"reply_to_message_id": update.effective_message.message_id}
    return {}


# ══════════════════════════════════════════════════════════════════════════════
# UI HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def make_main_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("📦 دریافت کانفیگ", callback_data="get_configs")],
        [
            InlineKeyboardButton("🔧 فیلتر پروتکل", callback_data="menu_proto"),
            InlineKeyboardButton("🌍 فیلتر کشور",   callback_data="menu_country"),
        ],
        [
            InlineKeyboardButton("🎲 کانفیگ تصادفی", callback_data="random_cfg"),
            InlineKeyboardButton("📊 آمار سیستم",    callback_data="stats"),
        ],
    ])


def is_admin(user_id: int) -> bool:
    return user_id == Config.ADMIN_ID


def safe_truncate(text: str, max_len: int = 4000) -> str:
    if len(text) <= max_len:
        return text
    truncated = text[:max_len]
    if truncated.count("`") % 2 == 1:
        truncated += "`"
    return truncated + "\n\n`... (متن بریده شد)`"


async def send_main_menu(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    edit: bool = False,
) -> None:
    user_id  = update.effective_user.id
    prefs    = await DatabaseManager.get_user_prefs(user_id)
    in_group = _is_group_chat(update)
    rk       = _reply_kwargs(update, in_group)

    if CacheManager.is_loading and not CacheManager._cache:
        text = (
            "🔄 *ربات در حال بارگذاری اولیه کش است...*\n\n"
            "چند ثانیه صبر کنید و سپس /start را مجدداً ارسال کنید."
        )
        if edit and update.callback_query:
            try:
                await update.callback_query.edit_message_text(text, parse_mode="Markdown")
            except BadRequest:
                pass
        else:
            await context.bot.send_message(
                chat_id=update.effective_chat.id,
                text=text,
                parse_mode="Markdown",
                **rk,
            )
        return

    country_txt = country_display(prefs["country"])
    reqs, cfgs  = await DatabaseManager.check_rate_limit(user_id)

    if is_admin(user_id):
        text = (
            f"🤖 *ربات مدیریت مخازن V2Ray*\n\n"
            f"⏰ آخرین بروزرسانی: `{CacheManager._last_update}`\n"
            f"📊 کل کانفیگ‌های موجود: `{len(CacheManager._cache)}`\n\n"
            f"⚙️ *فیلتر فعلی:* `{prefs['protocol']}` | `{country_txt}`\n"
            f"👑 *حساب ادمین — بدون محدودیت روزانه*\n\n"
            f"👇 گزینه‌ای انتخاب کنید:"
        )
    else:
        remaining_cfgs = max(0, Config.MAX_DAILY_CONFIGS - cfgs)
        text = (
            f"🤖 *ربات مدیریت مخازن V2Ray*\n\n"
            f"⏰ آخرین بروزرسانی: `{CacheManager._last_update}`\n"
            f"📊 کل کانفیگ‌های موجود: `{len(CacheManager._cache)}`\n\n"
            f"⚙️ *فیلتر فعلی شما:*\n"
            f"🔹 پروتکل: `{prefs['protocol']}`\n"
            f"🔸 کشور: `{country_txt}`\n\n"
            f"📈 *مصرف امروز:*\n"
            f"🔢 درخواست‌ها: `{reqs}/{Config.MAX_DAILY_REQUESTS}`\n"
            f"📦 کانفیگ دریافتی: `{cfgs}/{Config.MAX_DAILY_CONFIGS}` "
            f"(باقی‌مانده: `{remaining_cfgs}`)\n\n"
            f"👇 گزینه‌ای انتخاب کنید:"
        )

    if edit and update.callback_query:
        try:
            await update.callback_query.edit_message_text(
                text, reply_markup=make_main_keyboard(), parse_mode="Markdown"
            )
        except BadRequest:
            await context.bot.send_message(
                chat_id=update.effective_chat.id,
                text=text,
                reply_markup=make_main_keyboard(),
                parse_mode="Markdown",
                **rk,
            )
    else:
        await context.bot.send_message(
            chat_id=update.effective_chat.id,
            text=text,
            reply_markup=make_main_keyboard(),
            parse_mode="Markdown",
            **rk,
        )


# ══════════════════════════════════════════════════════════════════════════════
# GLOBAL PRE-HANDLER — ban check + activity tracking
# ══════════════════════════════════════════════════════════════════════════════
async def global_guard(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """
    Runs in handler group -1 (before all others).
    Fix [26]: silently drops all group messages unless the bot is addressed.
    Also blocks banned users and tracks activity.
    """
    user = update.effective_user
    if not user:
        return

    # Fix [26]: group silence — drop silently unless bot is addressed
    if _is_group_chat(update):
        bot_username = context.bot.username if context.bot else None
        if not _bot_is_addressed(update, bot_username):
            raise ApplicationHandlerStop

    if await DatabaseManager.is_banned(user.id):
        raise ApplicationHandlerStop

    await DatabaseManager.touch_user(user.id, user.username)


# ══════════════════════════════════════════════════════════════════════════════
# USER COMMAND HANDLERS
# ══════════════════════════════════════════════════════════════════════════════
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await DatabaseManager.set_user_pref(update.effective_user.id, "awaiting_count", False)
    await send_main_menu(update, context, edit=False)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await DatabaseManager.set_user_pref(update.effective_user.id, "awaiting_count", False)
    in_group = _is_group_chat(update)
    rk       = _reply_kwargs(update, in_group)

    text = (
        "❓ *راهنمای استفاده از ربات:*\n\n"
        "1️⃣ *دریافت کانفیگ:* دکمه «دریافت کانفیگ» را بزنید، سپس تعداد مورد نیاز را وارد کنید.\n"
        "   - کمتر از ۱۰: پیام متنی\n"
        "   - ۱۰ یا بیشتر: فایل `.txt`\n\n"
        "2️⃣ *فیلترها:* پروتکل و کشور مقصد را از منوی اصلی تنظیم کنید.\n\n"
        "3️⃣ *کانفیگ تصادفی:* یک کانفیگ تصادفی منطبق بر فیلترهای شما.\n\n"
        "4️⃣ *محدودیت روزانه:* هر کاربر روزانه محدودیت دریافت دارد.\n\n"
        "📌 /start برای بازگشت به منوی اصلی."
    )
    if is_admin(update.effective_user.id):
        text += (
            "\n\n━━━━━━━━━━━━━━━\n"
            "👑 *دستورات ادمین:*\n\n"
            "*مدیریت منابع:*\n"
            "`/addsource <url>` — افزودن منبع جدید\n"
            "`/removesource <id>` — حذف منبع\n"
            "`/sources` — لیست منابع و وضعیت‌شان\n"
            "`/refreshcache` — بروزرسانی فوری کش\n\n"
            "*کانال:*\n"
            "`/postchannel` — ارسال دستی به کانال\n\n"
            "*آمار و مانیتورینگ:*\n"
            "`/stats` — آمار کامل سیستم و کاربران\n"
            "`/force_update` — اجرای فوری اسکرپ + گزارش تکراری‌ها\n\n"
            "*مدیریت کاربران:*\n"
            "`/broadcast <پیام>` — ارسال همگانی به همه کاربران\n"
            "`/ban <user_id> [دلیل]` — مسدود کردن کاربر\n"
            "`/unban <user_id>` — رفع مسدودیت کاربر"
        )
    await update.message.reply_text(text, parse_mode="Markdown", **rk)


# ══════════════════════════════════════════════════════════════════════════════
# FILTER MENU HANDLER
# ══════════════════════════════════════════════════════════════════════════════
async def handle_filter_menus(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    data: str,
    prefs: dict,
) -> None:
    query   = update.callback_query
    user_id = update.effective_user.id

    await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)

    if data == "menu_proto":
        protocols = ["ALL", "VLESS", "VMESS", "TROJAN", "SS", "HYSTERIA2", "WIREGUARD", "TUIC"]
        kb = []
        for i in range(0, len(protocols), 2):
            row = []
            for p in protocols[i: i + 2]:
                mark = " ✅" if prefs["protocol"] == p else ""
                row.append(
                    InlineKeyboardButton(f"{p}{mark}", callback_data=f"set_proto_{p}")
                )
            kb.append(row)
        kb.append([InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")])
        try:
            await query.edit_message_text(
                "🔧 *پروتکل مورد نظر را انتخاب کنید:*",
                reply_markup=InlineKeyboardMarkup(kb),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    elif data.startswith("set_proto_"):
        new_p = data.removeprefix("set_proto_")
        await DatabaseManager.set_user_pref(user_id, "protocol", new_p)
        prefs["protocol"] = new_p
        await handle_filter_menus(update, context, "menu_proto", prefs)

    elif data == "menu_country":
        kb = []
        all_mark = " ✅" if prefs["country"] == "ALL" else ""
        kb.append([
            InlineKeyboardButton(f"🌍 همه کشورها{all_mark}", callback_data="set_cty_ALL")
        ])
        codes = list(COUNTRY_MAP.keys())
        for i in range(0, len(codes), 3):
            row = []
            for code in codes[i: i + 3]:
                flag, name = COUNTRY_MAP.get(code, _UNKNOWN_COUNTRY)
                mark = " ✅" if prefs["country"] == code else ""
                row.append(
                    InlineKeyboardButton(
                        f"{flag} {name}{mark}", callback_data=f"set_cty_{code}"
                    )
                )
            kb.append(row)
        kb.append([InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")])
        try:
            await query.edit_message_text(
                "🌍 *کشور مقصد را انتخاب کنید:*",
                reply_markup=InlineKeyboardMarkup(kb),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    elif data.startswith("set_cty_"):
        new_c = data.removeprefix("set_cty_")
        await DatabaseManager.set_user_pref(user_id, "country", new_c)
        prefs["country"] = new_c
        await handle_filter_menus(update, context, "menu_country", prefs)


# ══════════════════════════════════════════════════════════════════════════════
# CALLBACK QUERY ROUTER
# ══════════════════════════════════════════════════════════════════════════════
async def user_callback_router(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return

    await query.answer()
    user_id = update.effective_user.id
    prefs   = await DatabaseManager.get_user_prefs(user_id)
    data    = query.data or ""

    if data == "main_menu":
        await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
        await send_main_menu(update, context, edit=True)

    elif (
        data in ("menu_proto", "menu_country")
        or data.startswith("set_proto_")
        or data.startswith("set_cty_")
    ):
        await handle_filter_menus(update, context, data, prefs)

    elif data == "get_configs":
        matches = CacheManager.get_filtered(prefs["protocol"], prefs["country"])

        if not matches:
            c_label = country_display(prefs["country"])
            try:
                await query.edit_message_text(
                    f"❌ هیچ کانفیگی با فیلترهای فعلی یافت نشد.\n"
                    f"📌 پروتکل: `{prefs['protocol']}` | کشور: `{c_label}`\n\n"
                    f"💡 فیلترها را روی «همه» تنظیم کنید.",
                    reply_markup=InlineKeyboardMarkup(
                        [[InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")]]
                    ),
                    parse_mode="Markdown",
                )
            except BadRequest:
                pass
            return

        if not is_admin(user_id):
            reqs, _ = await DatabaseManager.check_rate_limit(user_id)
            if reqs >= Config.MAX_DAILY_REQUESTS:
                try:
                    await query.edit_message_text(
                        f"⚠️ سقف درخواست روزانه ({Config.MAX_DAILY_REQUESTS} بار) "
                        f"به پایان رسیده. فردا مجدداً تلاش کنید.",
                        reply_markup=InlineKeyboardMarkup(
                            [[InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")]]
                        ),
                    )
                except BadRequest:
                    pass
                return

        await DatabaseManager.set_user_pref(user_id, "awaiting_count", True)
        try:
            await query.edit_message_text(
                f"🔢 *تعداد کانفیگ مورد نیاز را ارسال کنید:*\n\n"
                f"📊 موجودی با فیلتر شما: `{len(matches)}` کانفیگ",
                reply_markup=InlineKeyboardMarkup(
                    [[InlineKeyboardButton("❌ انصراف", callback_data="main_menu")]]
                ),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    elif data == "random_cfg":
        matches = CacheManager.get_filtered(prefs["protocol"], prefs["country"])
        if not matches:
            try:
                await query.edit_message_text(
                    "❌ کانفیگی با فیلتر فعلی یافت نشد.",
                    reply_markup=InlineKeyboardMarkup(
                        [[InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")]]
                    ),
                )
            except BadRequest:
                pass
            return

        if not is_admin(user_id):
            reqs, cfgs = await DatabaseManager.check_rate_limit(user_id)
            if reqs >= Config.MAX_DAILY_REQUESTS or cfgs >= Config.MAX_DAILY_CONFIGS:
                try:
                    await query.edit_message_text(
                        "⚠️ سقف روزانه تمام شده. فردا مجدداً تلاش کنید.",
                        reply_markup=InlineKeyboardMarkup(
                            [[InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")]]
                        ),
                    )
                except BadRequest:
                    pass
                return

        cfg     = random.choice(matches)
        display = cfg if len(cfg) < 3000 else cfg[:3000] + "..."
        await DatabaseManager.increment_usage(user_id, 1)
        try:
            await query.edit_message_text(
                f"🎲 *کانفیگ تصادفی:*\n\n`{display}`",
                reply_markup=InlineKeyboardMarkup([
                    [InlineKeyboardButton("🔄 یکی دیگه",   callback_data="random_cfg")],
                    [InlineKeyboardButton("🔙 منوی اصلی", callback_data="main_menu")],
                ]),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass

    elif data == "stats":
        s = CacheManager.stats()
        top_proto = " | ".join(
            f"{k.upper()}:{v}"
            for k, v in sorted(s["protocols"].items(), key=lambda x: -x[1])[:6]
        )
        try:
            await query.edit_message_text(
                f"📊 *آمار سیستم:*\n\n"
                f"🗄 کل کانفیگ‌ها: `{s['total']}`\n"
                f"⏱ آخرین بروزرسانی: `{s['last_update']}`\n\n"
                f"📡 پروتکل‌ها:\n`{top_proto}`",
                reply_markup=InlineKeyboardMarkup(
                    [[InlineKeyboardButton("🔙 بازگشت", callback_data="main_menu")]]
                ),
                parse_mode="Markdown",
            )
        except BadRequest:
            pass


# ══════════════════════════════════════════════════════════════════════════════
# MESSAGE HANDLER  (awaiting numeric count input)
# ══════════════════════════════════════════════════════════════════════════════
async def user_message_count_handler(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    user_id  = update.effective_user.id
    prefs    = await DatabaseManager.get_user_prefs(user_id)
    in_group = _is_group_chat(update)
    rk       = _reply_kwargs(update, in_group)

    if not prefs["awaiting_count"]:
        return

    text = update.message.text.strip()
    if not text.isdigit() or int(text) <= 0:
        await update.message.reply_text(
            "❌ لطفاً فقط یک عدد صحیح مثبت وارد کنید:", **rk
        )
        return

    original  = int(text)
    requested = min(original, Config.MAX_CONFIGS_PER_REQUEST)

    if requested < original:
        await update.message.reply_text(
            f"⚠️ تعداد درخواستی به حداکثر `{requested}` محدود شد.",
            parse_mode="Markdown",
            **rk,
        )

    if not is_admin(user_id):
        _, cfgs_today = await DatabaseManager.check_rate_limit(user_id)
        remaining = max(0, Config.MAX_DAILY_CONFIGS - cfgs_today)
        if remaining <= 0:
            await update.message.reply_text(
                "⚠️ ظرفیت کانفیگ روزانه شما تمام شده. فردا مجدداً تلاش کنید.", **rk
            )
            await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
            return
        if requested > remaining:
            await update.message.reply_text(
                f"⚠️ به دلیل محدودیت روزانه، تعداد به `{remaining}` تقلیل یافت.",
                parse_mode="Markdown",
                **rk,
            )
        requested = min(requested, remaining)

    matches = CacheManager.get_filtered(prefs["protocol"], prefs["country"])
    if not matches:
        await update.message.reply_text(
            "❌ کانفیگی با فیلتر فعلی موجود نیست.", **rk
        )
        await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
        return

    final = min(requested, len(matches))
    if final < requested:
        await update.message.reply_text(
            f"⚠️ تنها `{final}` کانفیگ با فیلتر شما موجود بود.",
            parse_mode="Markdown",
            **rk,
        )

    selected = random.sample(matches, final)
    await DatabaseManager.set_user_pref(user_id, "awaiting_count", False)
    await DatabaseManager.increment_usage(user_id, len(selected))

    if len(selected) < 10:
        payload = f"📦 *کانفیگ‌های شما ({len(selected)} عدد):*\n\n"
        payload += "\n\n".join(f"`{c}`" for c in selected)
        await update.message.reply_text(
            safe_truncate(payload, 4090), parse_mode="Markdown", **rk
        )
    else:
        content = "\n".join(selected).encode("utf-8")
        bio = io.BytesIO(content)
        bio.seek(0)
        filename = f"{prefs['protocol']}_configs_{len(selected)}.txt"
        await context.bot.send_document(
            chat_id=update.effective_chat.id,
            document=bio,
            filename=filename,
            caption=(
                f"📦 `{len(selected)}` کانفیگ (پروتکل: {prefs['protocol']})"
            ),
            parse_mode="Markdown",
            **rk,
        )

    await send_main_menu(update, context, edit=False)


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN COMMAND HANDLERS
# ══════════════════════════════════════════════════════════════════════════════
async def admin_add_source(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.message.reply_text(
            "❌ مثال:\n`/addsource https://example.com/sub.txt`",
            parse_mode="Markdown",
        )
        return
    url    = context.args[0].strip()
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc or parsed.scheme not in ("http", "https"):
        await update.message.reply_text(
            "❌ آدرس نامعتبر است. باید با http:// یا https:// شروع شود."
        )
        return
    success = await DatabaseManager.add_source(url)
    await update.message.reply_text(
        "✅ منبع اضافه شد." if success else "❌ منبع تکراری است یا خطایی رخ داد."
    )


async def admin_remove_source(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    if not context.args or not context.args[0].isdigit():
        await update.message.reply_text(
            "❌ مثال:\n`/removesource 3`", parse_mode="Markdown"
        )
        return
    success = await DatabaseManager.remove_source(int(context.args[0]))
    await update.message.reply_text(
        "✅ منبع حذف شد." if success else "❌ شناسه یافت نشد."
    )


async def admin_list_sources(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    srcs  = await DatabaseManager.get_all_sources()
    lines = ["🔗 *لیست منابع ثبت شده:*\n"]
    for r in srcs:
        status = "🟢" if r[2] == 1 else "🔴"
        lines.append(f"{status} `{r[0]}` | خطا: `{r[3]}`\n`{r[1]}`\n")
    await update.message.reply_text(
        safe_truncate("\n".join(lines)), parse_mode="Markdown"
    )


async def admin_force_refresh(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    msg   = await update.message.reply_text("🔄 در حال بروزرسانی کش...")
    count = await CacheManager.reload()
    await msg.edit_text(
        f"✅ بروزرسانی کامل شد. کانفیگ‌های فعال: `{count}`",
        parse_mode="Markdown",
    )


async def admin_post_channel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    if not Config.CHANNEL_ID:
        await update.message.reply_text("❌ CHANNEL_ID تنظیم نشده است.")
        return
    sent = await _do_channel_post(context)
    await update.message.reply_text(
        "✅ کانفیگ‌ها به کانال ارسال شدند." if sent
        else "❌ ارسال ناموفق — کانفیگی با فیلتر کانال یافت نشد."
    )


async def admin_stats_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return

    s          = CacheManager.stats()
    proto_lines = "\n".join(
        f"  • {k.upper()}: `{v}`"
        for k, v in sorted(s["protocols"].items(), key=lambda x: -x[1])
    )
    srcs         = await DatabaseManager.get_all_sources()
    active_count = sum(1 for r in srcs if r[2] == 1)
    total_users  = await DatabaseManager.count_total_users()
    recent_users = await DatabaseManager.get_recent_active_users(5)
    banned       = await DatabaseManager.get_banned_users()

    recent_lines = []
    for row in recent_users:
        uid, uname, last_seen = row[0], row[1], row[2]
        uname_display = f"@{uname}" if uname else "(بدون یوزرنیم)"
        ts_display    = last_seen.replace("T", " ")[:16] if last_seen else "—"
        recent_lines.append(f"  • `{uid}` {uname_display} — {ts_display}")
    recent_block = "\n".join(recent_lines) if recent_lines else "  (هنوز کاربری ثبت نشده)"

    uptime_str = _format_uptime(time.time() - _BOT_START_TIME)
    mem_str    = _get_memory_usage()

    text = (
        f"📊 *آمار مدیریتی سیستم:*\n\n"
        f"👥 *کاربران:*\n"
        f"  • کل کاربران ثبت‌شده: `{total_users}`\n"
        f"  • کاربران مسدود: `{len(banned)}`\n\n"
        f"🆕 *۵ کاربر اخیر فعال:*\n{recent_block}\n\n"
        f"🗄 *کانفیگ‌ها:*\n"
        f"  • کل کانفیگ‌های فعال: `{s['total']}`\n"
        f"  • آخرین بروزرسانی: `{s['last_update']}`\n"
        f"  • منابع فعال: `{active_count}` از `{len(srcs)}`\n\n"
        f"📡 *توزیع پروتکل:*\n{proto_lines}\n\n"
        f"⚙️ *سیستم:*\n"
        f"  • مدت فعالیت: `{uptime_str}`\n"
        f"  • حافظه مصرفی: `{mem_str}`"
    )
    await update.message.reply_text(safe_truncate(text), parse_mode="Markdown")


async def admin_force_update(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return

    before_count = len(CacheManager._cache)
    msg          = await update.message.reply_text("🔄 در حال اجرای اسکرپ کامل منابع...")

    started     = time.monotonic()
    after_count = await CacheManager.reload()
    elapsed     = time.monotonic() - started

    s           = CacheManager.stats()
    proto_lines = " | ".join(
        f"{k.upper()}:{v}"
        for k, v in sorted(s["protocols"].items(), key=lambda x: -x[1])[:6]
    )

    await msg.edit_text(
        f"✅ *اسکرپ کامل شد.*\n\n"
        f"⏱ مدت زمان: `{elapsed:.1f}` ثانیه\n"
        f"📦 کانفیگ قبل: `{before_count}`\n"
        f"📦 کانفیگ بعد: `{after_count}`\n"
        f"📡 توزیع: `{proto_lines}`",
        parse_mode="Markdown",
    )


async def admin_broadcast(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return

    if not context.args:
        await update.message.reply_text(
            "❌ مثال:\n`/broadcast پیام شما اینجا`", parse_mode="Markdown"
        )
        return

    message_text = " ".join(context.args)
    user_ids     = await DatabaseManager.get_all_user_ids()

    if not user_ids:
        await update.message.reply_text("❌ هیچ کاربری در دیتابیس ثبت نشده.")
        return

    status_msg = await update.message.reply_text(
        f"📤 شروع ارسال به `{len(user_ids)}` کاربر...", parse_mode="Markdown"
    )

    sent, failed = 0, 0
    for uid in user_ids:
        # Fix [30] — FloodWait / RetryAfter handling:
        #   Telegram issues a RetryAfter error when bulk-send rate is exceeded.
        #   The exception carries .retry_after (seconds to wait).
        #   We sleep exactly that long and retry once before counting as failed.
        for attempt in range(2):
            try:
                await context.bot.send_message(
                    chat_id=uid,
                    text=f"📢 *پیام از ادمین:*\n\n{message_text}",
                    parse_mode="Markdown",
                )
                sent += 1
                break
            except TelegramError as exc:
                retry_after = getattr(exc, "retry_after", None)
                if retry_after and attempt == 0:
                    logger.warning(f"Broadcast FloodWait: sleeping {retry_after}s")
                    await asyncio.sleep(float(retry_after) + 0.5)
                    # loop continues → attempt 1
                else:
                    failed += 1
                    break
        await asyncio.sleep(0.05)  # baseline anti-flood: ~20 msg/sec

    await status_msg.edit_text(
        f"✅ *ارسال همگانی کامل شد.*\n\n"
        f"📨 موفق: `{sent}`\n"
        f"❌ ناموفق: `{failed}` (مسدود/بلاک شده)",
        parse_mode="Markdown",
    )


async def admin_ban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return

    if not context.args or not context.args[0].lstrip("-").isdigit():
        await update.message.reply_text(
            "❌ مثال:\n`/ban 123456789 دلیل اختیاری`", parse_mode="Markdown"
        )
        return

    target_id = int(context.args[0])
    if target_id == Config.ADMIN_ID:
        await update.message.reply_text("❌ نمی‌توانید ادمین را مسدود کنید.")
        return

    reason = " ".join(context.args[1:]) if len(context.args) > 1 else ""
    await DatabaseManager.ban_user(target_id, reason)
    await update.message.reply_text(
        f"✅ کاربر `{target_id}` مسدود شد." + (f"\nدلیل: {reason}" if reason else ""),
        parse_mode="Markdown",
    )


async def admin_unban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return

    if not context.args or not context.args[0].isdigit():
        await update.message.reply_text(
            "❌ مثال:\n`/unban 123456789`", parse_mode="Markdown"
        )
        return

    target_id = int(context.args[0])
    success   = await DatabaseManager.unban_user(target_id)
    await update.message.reply_text(
        f"✅ کاربر `{target_id}` رفع مسدودیت شد." if success
        else f"❌ کاربر `{target_id}` در لیست مسدودها نبود.",
        parse_mode="Markdown",
    )


# ══════════════════════════════════════════════════════════════════════════════
# SYSTEM METRICS HELPERS
# ══════════════════════════════════════════════════════════════════════════════
_BOT_START_TIME = time.time()


def _format_uptime(seconds: float) -> str:
    seconds      = int(seconds)
    days, rem    = divmod(seconds, 86400)
    hours, rem   = divmod(rem, 3600)
    minutes, _   = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}روز")
    if hours:
        parts.append(f"{hours}ساعت")
    parts.append(f"{minutes}دقیقه")
    return " ".join(parts)


def _get_memory_usage() -> str:
    """Best-effort memory usage via /proc (Linux/Railway). Falls back gracefully."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return f"{kb / 1024:.1f} MB"
    except Exception:
        pass
    return "نامشخص"


# ══════════════════════════════════════════════════════════════════════════════
# CHANNEL POST HELPER
# ══════════════════════════════════════════════════════════════════════════════
async def _do_channel_post(context: ContextTypes.DEFAULT_TYPE) -> bool:
    if not Config.CHANNEL_ID:
        return False
    filtered = CacheManager.get_channel_configs()
    if not filtered:
        logger.warning("⚠️  Channel post skipped — no configs match the filter.")
        return False
    count   = min(Config.CHANNEL_POST_COUNT, len(filtered))
    sampled = random.sample(filtered, count)
    payload = (
        "📡 *بروزرسانی دوره‌ای کانفیگ‌ها:*\n\n"
        + "\n\n".join(f"`{c}`" for c in sampled)
    )
    try:
        await context.bot.send_message(
            chat_id=Config.CHANNEL_ID,
            text=safe_truncate(payload),
            parse_mode="Markdown",
        )
        logger.info(f"✅ Channel post sent ({count} configs).")
        return True
    except TelegramError as exc:
        logger.error(f"❌ Channel post failed: {exc}")
        return False


# ══════════════════════════════════════════════════════════════════════════════
# SCHEDULED JOBS
# ══════════════════════════════════════════════════════════════════════════════
async def cron_cache_refresh(context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        await CacheManager.reload()
    except Exception as exc:
        logger.error(f"cron_cache_refresh error: {exc}", exc_info=True)


async def cron_channel_autopost(context: ContextTypes.DEFAULT_TYPE) -> None:
    try:
        await _do_channel_post(context)
    except Exception as exc:
        logger.error(f"cron_channel_autopost error: {exc}", exc_info=True)


# ══════════════════════════════════════════════════════════════════════════════
# APPLICATION LIFECYCLE
# ══════════════════════════════════════════════════════════════════════════════
async def post_init(application: Application) -> None:
    """
    Runs inside the event loop after Application is built but before polling.
    Safe place for all async init work and asyncio.create_task() calls.
    """
    await DatabaseManager.init_db()
    await DatabaseManager.populate_default_sources()
    CountryDetector.initialize()
    await DatabaseManager.start_write_worker()   # Fix [27]: launch DB write queue worker
    asyncio.create_task(CacheManager.reload())
    logger.info("🚀 Initialisation complete. Cache loading in background...")


def main() -> None:
    """
    Entry point. run_polling() is synchronous and owns the event loop —
    must NOT be called from inside asyncio.run() or an async function.
    """
    Config.validate()

    app = (
        Application.builder()
        .token(Config.BOT_TOKEN)
        .post_init(post_init)
        .build()
    )

    # ── Scheduled jobs ────────────────────────────────────────────────────────
    jq = app.job_queue
    jq.run_repeating(cron_cache_refresh,    interval=Config.CACHE_REFRESH_INTERVAL, first=120)
    jq.run_repeating(cron_channel_autopost, interval=Config.CHANNEL_POST_INTERVAL,  first=180)

    # ── Global pre-handler (group=-1 → runs before all other handlers) ────────
    # Fix [26]: global_guard now handles group-silence logic in addition to
    # ban-checking and activity tracking.
    app.add_handler(
        MessageHandler(filters.ALL, global_guard), group=-1
    )
    app.add_handler(CallbackQueryHandler(global_guard), group=-1)

    # ── User-facing handlers ──────────────────────────────────────────────────
    # Fix [26]: group filter kept on user handlers so they can only be triggered
    # from private chat OR when the bot is @mentioned/replied-to in a group
    # (the global_guard above drops all other group traffic before reaching here).
    all_chats = filters.ALL  # global_guard already enforces group silence

    app.add_handler(CommandHandler("start",        start_command,        filters=all_chats))
    app.add_handler(CommandHandler("help",         help_command,         filters=all_chats))
    app.add_handler(CommandHandler("addsource",    admin_add_source,     filters=all_chats))
    app.add_handler(CommandHandler("removesource", admin_remove_source,  filters=all_chats))
    app.add_handler(CommandHandler("sources",      admin_list_sources,   filters=all_chats))
    app.add_handler(CommandHandler("refreshcache", admin_force_refresh,  filters=all_chats))
    app.add_handler(CommandHandler("postchannel",  admin_post_channel,   filters=all_chats))
    app.add_handler(CommandHandler("stats",        admin_stats_command,  filters=all_chats))
    app.add_handler(CommandHandler("force_update", admin_force_update,   filters=all_chats))
    app.add_handler(CommandHandler("broadcast",    admin_broadcast,      filters=all_chats))
    app.add_handler(CommandHandler("ban",          admin_ban,            filters=all_chats))
    app.add_handler(CommandHandler("unban",        admin_unban,          filters=all_chats))

    app.add_handler(CallbackQueryHandler(user_callback_router))
    # Fix [31] — restrict count-input handler to private chats at the PTB
    # filter level, not just inside the handler body.  This prevents the
    # coroutine from being scheduled at all for every group text message,
    # eliminating unnecessary event-loop load under high group traffic.
    app.add_handler(
        MessageHandler(
            filters.TEXT & ~filters.COMMAND & filters.ChatType.PRIVATE,
            user_message_count_handler,
        )
    )

    logger.info("🚀 Starting polling...")
    app.run_polling(drop_pending_updates=True, allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
