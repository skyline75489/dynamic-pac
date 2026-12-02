"""
GFWList / remote PAC provider for dynamic-pac.

Two-phase design with Redis-backed caching:
1. On startup / seed: try Redis -> remote URL -> local fallback file.
   Raw PAC content (without proxy) is cached.
2. Per-request: inject PAC_PROXY via regex replacement.
   Stale data triggers a background refresh.
"""

import asyncio
import json
import logging
import os
import re
import time
from pathlib import Path

import httpx

logger = logging.getLogger("dynamic-pac.gfwlist")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
REMOTE_PAC_URL = os.getenv("REMOTE_PAC_URL", "").strip()
FETCH_PROXY = os.getenv("FETCH_PROXY", "").strip() or None
GFWLIST_CACHE_TTL = int(os.getenv("GFWLIST_CACHE_TTL", "86400"))
FALLBACK_PAC_PATH = os.getenv("FALLBACK_PAC_PATH", "fallback.pac").strip()

if not REMOTE_PAC_URL:
    raise RuntimeError("REMOTE_PAC_URL environment variable is required")

GFWLIST_REDIS_KEY = "gfwlist:content"

# ---------------------------------------------------------------------------
# Redis (optional, set by app.py at startup)
# ---------------------------------------------------------------------------
_redis = None


def set_redis(client) -> None:
    global _redis
    _redis = client
    if client is not None:
        logger.info("Redis configured for gfwlist PAC")


# ---------------------------------------------------------------------------
# Proxy injection
# ---------------------------------------------------------------------------
_PROXY_RE = re.compile(r"var\s+proxy\s*=\s*'[^']*'\s*;")


def _inject_proxy(content: str, proxy: str) -> str:
    new = _PROXY_RE.sub(lambda _: f"var proxy = '{proxy}';", content, count=1)
    if new == content:
        logger.warning("proxy var not found in PAC — prepending")
        new = f"var proxy = '{proxy}';\n{content}"
    return new


# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------
_PAC_MARKER = "FindProxyForURL"


def _looks_like_pac(content: str) -> bool:
    """Cheap check that a body is a PAC and not an error page.

    A captive portal or proxy error page answers 200 with HTML, and caching
    that would serve HTML as a PAC while /health still reported healthy.
    FindProxyForURL is the one function every PAC defines.
    """
    return bool(content) and _PAC_MARKER in content


def _build_client() -> httpx.AsyncClient:
    kwargs: dict = {"timeout": 30.0}
    if FETCH_PROXY:
        kwargs["proxy"] = FETCH_PROXY
    return httpx.AsyncClient(**kwargs)


async def _fetch_remote() -> str | None:
    try:
        async with _build_client() as client:
            resp = await client.get(REMOTE_PAC_URL)
            resp.raise_for_status()
            if not _looks_like_pac(resp.text):
                logger.warning(
                    "Remote response rejected: no %s in %d bytes from %s",
                    _PAC_MARKER,
                    len(resp.text),
                    REMOTE_PAC_URL,
                )
                return None
            logger.info("Fetched remote PAC (%d bytes)", len(resp.text))
            return resp.text
    except Exception as e:
        # Retries can be frequent while unseeded, so keep this to one line and
        # leave the traceback for debug level.
        logger.warning("Remote fetch failed: %s", e)
        logger.debug("Remote fetch traceback", exc_info=True)
        return None


async def _read_redis() -> str | None:
    if _redis is None:
        return None
    try:
        data = await _redis.get(GFWLIST_REDIS_KEY)
        if data:
            text = data.decode("utf-8")
            if not _looks_like_pac(text):
                # A value written by an older build before fetch validation
                # existed: treat it as a miss so it gets overwritten.
                logger.warning("Redis PAC rejected: no %s in cached value", _PAC_MARKER)
                return None
            logger.info("Loaded PAC from Redis (%d bytes)", len(text))
            return text
        logger.info("Redis key %s not found", GFWLIST_REDIS_KEY)
    except Exception:
        logger.exception("Redis read failed")
    return None


async def _write_redis(content: str) -> None:
    if _redis is None:
        return
    try:
        await _redis.set(GFWLIST_REDIS_KEY, content, ex=GFWLIST_CACHE_TTL)
        logger.info("Written to Redis (TTL=%ds)", GFWLIST_CACHE_TTL)
    except Exception:
        logger.exception("Redis write failed")


def _load_fallback() -> str | None:
    path = Path(FALLBACK_PAC_PATH)
    if not path.is_file():
        logger.warning("Fallback file not found: %s", FALLBACK_PAC_PATH)
        return None
    try:
        content = path.read_text()
        logger.info("Loaded fallback PAC (%d bytes)", len(content))
        return content
    except Exception:
        logger.exception("Fallback load failed")
        return None


# ---------------------------------------------------------------------------
# Rules extraction
# ---------------------------------------------------------------------------
_RULES_RE = re.compile(r"var rules = (\[.*?\]);\s*\n\s*var lastRule", re.DOTALL)


def get_rules() -> dict | None:
    """Return parsed rules + proxy from the cached PAC.

    Returns {"rules": [[...], [...]], "proxy": "..."} or None
    if the cache hasn't been seeded yet.

    The proxy string is taken from PAC_PROXY env var (the serving-time
    injected value) rather than the cached PAC's placeholder, because
    the cached PAC may have a default/placeholder proxy like 127.0.0.1:1080.
    """
    if _cached_pac is None:
        # Still empty, so an earlier seed attempt failed. Retry in the
        # background: the CONNECT proxy's rule loop and /rules.json both come
        # through here, which makes them the recovery path for a bad start.
        _trigger_refresh()
        return None

    match = _RULES_RE.search(_cached_pac)
    if not match:
        logger.warning("Could not extract rules from cached PAC")
        return None

    try:
        rules = json.loads(match.group(1))
    except json.JSONDecodeError as e:
        logger.warning("Failed to parse rules JSON: %s", e)
        return None

    # Use the env-configured proxy (the real one injected at serving time)
    # Fall back to parsing from the cached PAC as a best-effort.
    proxy = os.getenv("PAC_PROXY", "").strip()
    if not proxy:
        proxy_match = _PROXY_RE.search(_cached_pac)
        proxy = proxy_match.group(0) if proxy_match else "PROXY __unknown__"

    return {"rules": rules, "proxy": proxy}


# ---------------------------------------------------------------------------
# In-memory cache
# ---------------------------------------------------------------------------
_cached_pac: str | None = None
_cached_at: float = 0.0
_last_refresh_attempt: float = 0.0
_refresh_lock = asyncio.Lock()

# Minimum spacing between retry attempts, so a burst of requests against an
# empty cache cannot turn into a fetch storm. Startup seeding bypasses this.
_MIN_REFRESH_INTERVAL = 5.0


def _is_stale() -> bool:
    if _cached_pac is None:
        return True
    return (time.monotonic() - _cached_at) >= GFWLIST_CACHE_TTL


# ---------------------------------------------------------------------------
# Source chain: Redis -> remote -> fallback
# ---------------------------------------------------------------------------
async def seed_cache() -> None:
    """Seed the cache at startup.

    Delegates to the refresh path so that seeding and recovery are the same
    code under the same lock: a seed that fails here is retried by any later
    request instead of leaving the cache empty until the process restarts.
    """
    await _do_refresh()


def _trigger_refresh() -> None:
    """Schedule a background refresh unless one is running or just attempted."""
    global _last_refresh_attempt

    if _refresh_lock.locked():
        return
    now = time.monotonic()
    if now - _last_refresh_attempt < _MIN_REFRESH_INTERVAL:
        return
    try:
        asyncio.create_task(_do_refresh())
    except RuntimeError:
        # No running event loop (sync caller); a later call will retry.
        logger.debug("Cannot schedule PAC refresh: no running event loop")
        return
    _last_refresh_attempt = now


async def _do_refresh() -> None:
    global _cached_pac, _cached_at
    async with _refresh_lock:
        logger.info("Cache refresh started")

        # Try Redis first (another replica may have refreshed)
        content = await _read_redis()
        if content is not None:
            _cached_pac, _cached_at = content, time.monotonic()
            logger.info("Cache refreshed from Redis")
            return

        content = await _fetch_remote()
        if content is not None:
            _cached_pac, _cached_at = content, time.monotonic()
            await _write_redis(content)
            logger.info("Cache refreshed from remote")
            return

        content = _load_fallback()
        if content is not None:
            _cached_pac, _cached_at = content, time.monotonic()
            logger.warning("Remote and Redis failed — using local fallback")
            return

        logger.error("Refresh failed: all sources exhausted (keeping previous content)")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def get_pac_content(proxy: str) -> str | None:
    """Return the remote PAC with proxy injected.

    Returns None if cache hasn't been seeded yet.
    Triggers a background refresh if stale or still empty.
    """
    if _cached_pac is None:
        # Never seeded (or the seed failed): retry in the background rather
        # than staying 503 until the process restarts.
        _trigger_refresh()
        return None

    if _is_stale():
        _trigger_refresh()

    return _inject_proxy(_cached_pac, proxy)


def is_ready() -> bool:
    return _cached_pac is not None
