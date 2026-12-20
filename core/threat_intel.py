"""IP reputation, request limits and the shared SQL blocklist."""

import os
import time
import requests
from core.limits import count_attempt, reset_proxy_window
from storage.db import db_block_ip, db_check_ip, db_get_blocked_ips, db_unblock_ip
from typing import Dict, Any
from dotenv import load_dotenv

load_dotenv()

# ── Config from .env ──────────────────────────────────────────────────
ABUSEIPDB_ENABLED   = os.getenv("ABUSEIPDB_ENABLED", "false").lower() == "true"
ABUSEIPDB_API_KEY   = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSE_BLOCK_THRESH  = int(os.getenv("ABUSEIPDB_BLOCK_THRESHOLD", "50"))

RATE_LIMIT_MAX      = int(os.getenv("RATE_LIMIT_REQUESTS", "30"))
RATE_LIMIT_WINDOW   = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
RATE_BLOCK_TTL      = int(os.getenv("RATE_LIMIT_BLOCK_TTL_MINUTES", "60"))

# AbuseIPDB cache — avoid re-checking the same IP every request
# ip → {"score": int, "cached_at": float}
_abuse_cache: Dict[str, Dict] = {}
ABUSE_CACHE_TTL = 3600   # re-check IPs every hour


# ─────────────────────────────────────────────────────────────────────
#  RATE LIMITING
# ─────────────────────────────────────────────────────────────────────

def check_rate_limit(ip: str) -> Dict[str, Any]:
    """
    Sliding-window rate limiter.

    Returns:
        {"limited": bool, "request_count": int, "limit": int, "window_sec": int}
    """
    count = count_attempt("proxy", ip, RATE_LIMIT_WINDOW, RATE_LIMIT_MAX)
    if count > RATE_LIMIT_MAX:
        return {
            "limited":       True,
            "request_count": count,
            "limit":         RATE_LIMIT_MAX,
            "window_sec":    RATE_LIMIT_WINDOW,
            "message":       f"Rate limit exceeded: {count} requests in {RATE_LIMIT_WINDOW}s",
        }

    return {
        "limited":       False,
        "request_count": count,
        "limit":         RATE_LIMIT_MAX,
        "window_sec":    RATE_LIMIT_WINDOW,
    }


# ─────────────────────────────────────────────────────────────────────
#  LOCAL BLOCKLIST
# ─────────────────────────────────────────────────────────────────────

def block_ip(ip: str, reason="manual", ttl_minutes=None):
    db_block_ip(ip, reason=reason, ttl_minutes=ttl_minutes, auto=ttl_minutes is not None)


def unblock_ip(ip: str):
    reset_proxy_window(ip)
    db_unblock_ip(ip)


def get_blocked_ips():
    return db_get_blocked_ips()


def query_abuseipdb(ip: str) -> Dict[str, Any]:
    """
    Query AbuseIPDB for the reputation of an IP.

    Returns:
        {
            "abuse_score":   int,     # 0–100 confidence of abuse
            "total_reports": int,
            "country":       str,
            "isp":           str,
            "source":        "abuseipdb" | "cache" | "error"
        }
    """
    if not ABUSEIPDB_ENABLED or not ABUSEIPDB_API_KEY:
        return {"abuse_score": 0, "source": "disabled"}

    # Check cache first
    cached = _abuse_cache.get(ip)
    if cached and time.time() - cached["cached_at"] < ABUSE_CACHE_TTL:
        result = dict(cached)
        result["source"] = "cache"
        return result

    # Query the API
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key":    ABUSEIPDB_API_KEY,
                "Accept": "application/json",
            },
            params={
                "ipAddress":     ip,
                "maxAgeInDays":  90,
                "verbose":       "",
            },
            timeout=3,   # don't slow down requests if API is slow
        )

        if response.status_code == 200:
            data   = response.json().get("data", {})
            result = {
                "abuse_score":   data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "country":       data.get("countryCode", ""),
                "isp":           data.get("isp", ""),
                "source":        "abuseipdb",
                "cached_at":     time.time(),
            }
            # Cache the result
            _abuse_cache[ip] = result
            return result

        elif response.status_code == 429:
            print("[ThreatIntel] AbuseIPDB rate limit hit — daily quota reached")
            return {"abuse_score": 0, "source": "rate_limited"}

        else:
            return {"abuse_score": 0, "source": "error",
                    "error": f"HTTP {response.status_code}"}

    except requests.exceptions.Timeout:
        return {"abuse_score": 0, "source": "timeout"}
    except Exception as e:
        return {"abuse_score": 0, "source": "error", "error": str(e)}


# ─────────────────────────────────────────────────────────────────────
#  MAIN CHECK — called by proxy.py for every request
# ─────────────────────────────────────────────────────────────────────

def check_ip(ip: str, *, inspect_only=False) -> Dict[str, Any]:
    """An operator lookup must never consume another client's quota or change policy."""
    status = db_check_ip(ip)
    if status["is_blocked"]:
        return {**status, "source": "local_blocklist", "rate_info": None}

    rate = None if inspect_only else check_rate_limit(ip)
    if rate and rate["limited"]:
        block_ip(ip, reason="rate_limit", ttl_minutes=RATE_BLOCK_TTL)
        return {"ip": ip, "is_blocked": True, "reason": "rate_limit",
                "rate_info": rate, "source": "rate_limit"}

    abuse = query_abuseipdb(ip)
    score = abuse.get("abuse_score", 0)
    if score >= ABUSE_BLOCK_THRESH:
        reason = f"abuseipdb_score:{score}"
        if not inspect_only:
            block_ip(ip, reason=reason, ttl_minutes=RATE_BLOCK_TTL)
        return {"ip": ip, "is_blocked": True, "reason": reason, "rate_info": rate,
                "abuse_info": abuse, "source": "abuseipdb"}

    return {"ip": ip, "is_blocked": False, "rate_info": rate,
            "abuse_info": abuse if ABUSEIPDB_ENABLED else None, "source": "clean"}
