"""Optional single-issuer authorization code flow for named operators."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlencode, urlsplit

from flask import Response, current_app, g, jsonify, request
import jwt
import requests

from core.contracts import invalid_constant, unique_object
from core.limits import backend, count_attempt

TTL = 300
MAX_RESPONSE = 65536
CALLBACK = "/auth/sso/callback"


def configure(app, names):
    path = os.getenv("OIDC_FILE")
    if not path:
        return
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

    cfg = json.loads(Path(path).read_text(), object_pairs_hook=unique_object)
    fields = {"issuer", "authorization_endpoint", "token_endpoint", "redirect_uri",
              "client_id", "client_secret", "public_key", "acr"}
    if (not names or backend() is None or not isinstance(cfg, dict) or set(cfg) != fields | {"subjects"}
            or not all(isinstance(cfg[k], str) and cfg[k].strip() for k in fields)):
        raise ValueError("SSO requires named accounts, shared Redis and a complete provider file")
    for field in ("issuer", "authorization_endpoint", "token_endpoint", "redirect_uri"):
        url = urlsplit(cfg[field])
        if (url.scheme != "https" or not url.hostname or url.username is not None or url.fragment or url.query
                or re.search(r"[\\\s?#]", cfg[field]) or (field == "redirect_uri" and url.path != CALLBACK)):
            raise ValueError("Use fixed HTTPS endpoints and the dedicated callback")
    subjects = cfg["subjects"]
    if (not isinstance(subjects, dict) or not subjects
            or not all(isinstance(user, str) and user in names and 0 < len(sub) <= 255
                       for sub, user in subjects.items()) or len(set(subjects.values())) != len(subjects)):
        raise ValueError("Map distinct issuer subjects to named operators")
    key = load_pem_public_key(cfg.pop("public_key").encode())
    if not isinstance(key, RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Expected an RSA verification key of at least 2048 bits")
    cfg["key"] = key
    cfg["bindings"] = {
        user: hashlib.sha256(json.dumps([cfg["issuer"], cfg["client_id"], cfg["acr"], sub]).encode()).hexdigest()
        for sub, user in subjects.items()
    }
    app.extensions["oidc"] = cfg


def binding(user):
    return current_app.extensions.get("oidc", {}).get("bindings", {}).get(user)


def identify(cfg, token, nonce):
    claims = jwt.decode(token, cfg["key"], algorithms=["RS256"], issuer=cfg["issuer"],
                        audience=cfg["client_id"], options={"strict_aud": True,
                        "require": ["exp", "iat", "iss", "aud", "sub", "nonce", "acr"]})
    if (claims["nonce"] != nonce or claims["acr"] != cfg["acr"]
            or claims.get("azp", cfg["client_id"]) != cfg["client_id"]
            or type(claims["iat"]) is not int or type(claims["exp"]) is not int
            or not isinstance(claims["sub"], str) or claims["iat"] < time.time() - TTL):
        raise ValueError("Unexpected ID token claims")
    user = cfg["subjects"].get(claims["sub"])
    if not user:
        raise ValueError("Unmapped subject")
    return user, min(600, claims["exp"] - int(time.time()))


def exchange(cfg, code, verifier):
    with requests.Session() as client:
        client.trust_env = False
        response = client.post(cfg["token_endpoint"], auth=(cfg["client_id"], cfg["client_secret"]),
                               data=dict(grant_type="authorization_code", code=code, code_verifier=verifier,
                                         redirect_uri=cfg["redirect_uri"]), timeout=5,
                               allow_redirects=False, stream=True)
        try:
            mime = response.headers.get("Content-Type", "").partition(";")[0].strip().lower()
            if response.status_code != 200 or mime != "application/json":
                raise ValueError("Provider rejected sign-in")
            body = bytearray()
            for chunk in response.iter_content(4096):
                if len(body) + len(chunk) > MAX_RESPONSE:
                    raise ValueError("Oversize provider response")
                body.extend(chunk)
            payload = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object,
                                 parse_constant=invalid_constant)
            if (not isinstance(payload, dict) or "error" in payload
                    or not isinstance(payload.get("id_token"), str) or not payload["id_token"]):
                raise ValueError("Invalid identity response")
            return payload["id_token"]
        finally:
            response.close()


def install(bp):
    @bp.get("/sso")
    def sso_status():
        return jsonify(enabled="oidc" in current_app.extensions)

    @bp.post("/sso/start")
    def sso_start():
        cfg = current_app.extensions.get("oidc")
        if not cfg:
            return "", 404
        if count_attempt("sso", request.remote_addr or "unknown", 60, 12) > 12:
            return "", 429
        state, proof, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = dict(client_id=cfg["client_id"], redirect_uri=cfg["redirect_uri"], response_type="code",
                      scope="openid", state=state, nonce=nonce, code_challenge=challenge,
                      code_challenge_method="S256", acr_values=cfg["acr"])
        backend().set(f"nightwatch:oidc:{state}:{proof}", json.dumps([nonce, verifier]), ex=TTL)
        return jsonify(url=cfg["authorization_endpoint"] + "?" + urlencode(params), proof=proof)

    @bp.post("/sso/complete")
    def sso_complete():
        from api import auth
        cfg = current_app.extensions.get("oidc")
        if not cfg:
            return "", 404
        data = request.get_json(silent=True)
        if (not isinstance(data, dict) or not isinstance(data.get("code"), str) or not 1 <= len(data["code"]) <= 4096
                or not all(isinstance(data.get(k), str) and re.fullmatch(r"[\w-]{43}", data[k], re.ASCII)
                           for k in ("state", "proof"))):
            return "", 400
        record = backend().getdel(f"nightwatch:oidc:{data['state']}:{data['proof']}")
        if not record:
            return "", 401
        nonce, verifier = json.loads(record)
        try:
            user, ttl = identify(cfg, exchange(cfg, data["code"], verifier), nonce)
        except (jwt.InvalidTokenError, ValueError, TypeError, KeyError, RecursionError, requests.RequestException):
            return "", 401
        if ttl <= 0:
            return "", 401
        g.current_user = user
        g.token_payload = {"role": auth._ACCOUNTS[user][0]}
        return jsonify(token=auth._generate_token(user, ttl=ttl), expires_in=ttl, role=g.token_payload["role"])

    @bp.get("/sso/callback")
    def sso_callback():
        if "oidc" not in current_app.extensions:
            return "", 404
        nonce = secrets.token_urlsafe(24)
        body = """<!doctype html><meta charset="utf-8"><title>NIGHTWATCH sign-in</title>
        <p>Completing sign-in…</p><script nonce="NONCE">
        (async () => {
          const q = new URLSearchParams(location.search);
          history.replaceState(null, '', location.pathname);
          const proof = sessionStorage.getItem('nw_proof');
          sessionStorage.removeItem('nw_proof');
          if (!proof || q.has('error') || q.getAll('code').length !== 1 || q.getAll('state').length !== 1) throw Error();
          const response = await fetch('/auth/sso/complete', {method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({proof, code:q.get('code'), state:q.get('state')})});
          if (!response.ok) throw Error();
          sessionStorage.setItem('nw_token', (await response.json()).token);
          location.replace('/ui');
        })().catch(() => { document.querySelector('p').textContent='Sign-in failed. Return to the dashboard to retry.' });
        </script><a href="/ui">Dashboard</a>"""
        return Response(body.replace("NONCE", nonce), headers={
            "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; "
                                       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            "Referrer-Policy": "no-referrer",
        })
