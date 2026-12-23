"""
api/auth.py
NIGHTWATCH JWT Authentication

Endpoints:
  POST /auth/login    — username + password → JWT token
  POST /auth/refresh  — valid token → new token
  GET  /auth/status   — check if token is valid
  POST /auth/logout   — revoke the current session

Usage (protect a route):
  from api.auth import jwt_required

  @api_bp.route("/logs")
  @jwt_required
  def get_logs():
      ...
"""

import os
import jwt
import bcrypt
import re
import pyotp
from pyotp.exceptions import OTPVerificationError
from storage.db import accept_step
import datetime
from functools import wraps
from flask import Blueprint, request, jsonify, g
from dotenv import load_dotenv
from core.limits import count_attempt
from core import sessions
from api import sso

load_dotenv()

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")
sso.install(auth_bp)

# ── Config ────────────────────────────────────────────────────────────
JWT_SECRET  = os.environ["JWT_SECRET_KEY"]
JWT_EXPIRY  = int(os.getenv("JWT_EXPIRY_HOURS", "1"))
ADMIN_USER  = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASS  = os.getenv("ADMIN_PASSWORD", "")
ALGORITHM   = "HS256"

# Hash the password at startup (bcrypt is slow by design — do it once)
if not 1 <= JWT_EXPIRY <= 24:
    raise RuntimeError("Set JWT_EXPIRY_HOURS between 1 and 24")
_VERSIONS = {}
if os.getenv("OPERATOR_FILE"):
    from core.operators import directory
    _ACCOUNTS, _MFA, _VERSIONS = directory(os.environ["OPERATOR_FILE"])
else:
    _ACCOUNTS = {ADMIN_USER: ("admin", bcrypt.hashpw(ADMIN_PASS.encode(), bcrypt.gensalt()))}
    viewer_password = os.getenv("VIEWER_PASSWORD", "")
    if viewer_password:
        if (ADMIN_USER == "viewer" or viewer_password == ADMIN_PASS
                or not 12 <= len(viewer_password.encode()) <= 72):
            raise RuntimeError("Use distinct operator accounts and a unique 12–72 byte viewer password")
        _ACCOUNTS["viewer"] = ("viewer", bcrypt.hashpw(viewer_password.encode(), bcrypt.gensalt()))


# ─────────────────────────────────────────────────────────────────────
#  TOKEN HELPERS
# ─────────────────────────────────────────────────────────────────────

def mfa_settings():
    flag = os.getenv("REQUIRE_MFA", "0")
    if flag not in ("0", "1"):
        raise RuntimeError("REQUIRE_MFA must be 0 or 1")
    if flag == "0":
        return {}
    seeds = {role: os.getenv(role.upper() + "_TOTP_SECRET", "") for role, _ in _ACCOUNTS.values()}
    if (any(not re.fullmatch("[A-Z2-7]{32}", seed) for seed in seeds.values())
            or len(set(seeds.values())) != len(seeds)):
        raise RuntimeError("Set unique 32-character Base32 authenticator seeds")
    return seeds


if not _VERSIONS:
    _MFA = mfa_settings()


def valid_code(role, code):
    if not _MFA:
        return True
    if not isinstance(code, str) or not re.fullmatch("[0-9]{6}", code):
        return False
    try:
        step = pyotp.TOTP(_MFA[role]).verify_and_get_timecode(code, valid_window=1)
    except OTPVerificationError:
        return False
    return accept_step(role, step)


def _generate_token(username: str, *, ttl=None) -> str:
    """Issue a local session bounded by the operator or provider expiry."""
    import uuid
    ttl = JWT_EXPIRY * 3600 if ttl is None else min(ttl, JWT_EXPIRY * 3600)
    payload = {
        "sub":  username,
        "iat":  datetime.datetime.now(datetime.timezone.utc),
        "exp":  datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=ttl),
        "role": _ACCOUNTS[username][0],
        "mfa": bool(_MFA),
        "identity": sso.binding(username),
        "account_version": _VERSIONS.get(username),
        "jti":  str(uuid.uuid4()),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=ALGORITHM)
    sessions.register(payload["jti"], ttl)
    return token


def _verify_token(token: str) -> dict:
    """
    Verify and decode a JWT token.
    Returns the decoded payload or raises jwt.InvalidTokenError.
    """
    payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM],
                         options={"require": ["exp", "sub", "iat", "jti", "role"]})
    if _MFA and payload.get("mfa") is not True:
        raise jwt.InvalidTokenError("Sign in with MFA")
    if payload.get("identity") != sso.binding(payload["sub"]):
        raise jwt.InvalidTokenError("Identity mapping changed")
    account = _ACCOUNTS.get(payload["sub"])
    if payload.get("account_version") != _VERSIONS.get(payload["sub"]):
        raise jwt.InvalidTokenError("Sign in again")
    if not account or payload["role"] != account[0] or not sessions.active(payload["jti"]):
        raise jwt.InvalidTokenError("Invalid operator")
    return payload


def _get_token_from_request() -> str:
    """Extract token from Authorization: Bearer <token> header."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]
    return ""


# ─────────────────────────────────────────────────────────────────────
#  DECORATOR
# ─────────────────────────────────────────────────────────────────────

def require_operator():
    """Authenticate this request or return a Flask error response."""
    token = _get_token_from_request()
    if not token:
        return jsonify({"error": "Authentication required"}), 401
    try:
        payload = _verify_token(token)
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "Token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "Invalid token"}), 401
    g.current_user = payload["sub"]
    g.token_payload = payload
    return None


def jwt_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        error = require_operator()
        return error if error is not None else f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────────────────────────────

@auth_bp.route("/login", methods=["POST"])
def login():
    """
    Login with username + password.
    Returns a JWT token on success.

    Body: {"username": "admin", "password": "..."}
    """
    if count_attempt("login", request.remote_addr or "unknown", 60, 12) > 12:
        return jsonify({"error": "Too many login attempts"}), 429, {"Retry-After": "60"}
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("username", "password")):
        return jsonify({"error": "username and password required"}), 400
    username = data["username"].strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    if len(password.encode()) > 72:
        return jsonify({"error": "Invalid credentials"}), 401

    # bcrypt password verification (timing-safe)
    role, hashed = _ACCOUNTS.get(username, next(iter(_ACCOUNTS.values())))
    if not bcrypt.checkpw(password.encode(), hashed) or username not in _ACCOUNTS or sso.binding(username):
        return jsonify({"error": "Invalid credentials"}), 401

    if not valid_code(username if _VERSIONS else role, data.get("otp")):
        return jsonify({"error": "Invalid credentials or authenticator code"}), 401
    token = _generate_token(username)
    g.current_user = username
    g.token_payload = {"role": role}

    return jsonify({
        "token":      token,
        "expires_in": JWT_EXPIRY * 3600,
        "token_type": "Bearer",
        "username":   username,
        "role":       role,
    })


@auth_bp.route("/refresh", methods=["POST"])
@jwt_required
def refresh():
    """Exchange a valid (non-expired) token for a new one."""
    if g.token_payload.get("identity"):
        return jsonify(error="Sign in through the provider again"), 403
    if not sessions.active(g.token_payload["jti"], consume=True):
        return jsonify(error="Session expired"), 401
    new_token = _generate_token(g.current_user)
    return jsonify({
        "token":      new_token,
        "expires_in": JWT_EXPIRY * 3600,
        "token_type": "Bearer",
    })


@auth_bp.route("/status", methods=["GET"])
def status():
    """Check if the current token is valid."""
    token = _get_token_from_request()
    if not token:
        return jsonify({"authenticated": False, "message": "No token provided"})

    try:
        payload = _verify_token(token)
        return jsonify({
            "authenticated": True,
            "role":          payload["role"],
            "username":      payload.get("sub"),
            "expires_at":    payload.get("exp"),
        })
    except jwt.ExpiredSignatureError:
        return jsonify({"authenticated": False, "message": "Token expired"})
    except jwt.InvalidTokenError:
        return jsonify({"authenticated": False, "message": "Invalid token"})


@auth_bp.route("/logout", methods=["POST"])
@jwt_required
def logout():
    sessions.active(g.token_payload["jti"], consume=True)
    return jsonify({"message": "Logged out successfully"})
