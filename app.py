"""
app.py
NIGHTWATCH Flask Application Factory — 
Added: dashboard static file serving
"""

import os
import logging
import sys
from flask import Flask, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

load_dotenv()


def create_app() -> Flask:
    app = Flask(__name__, static_folder="dashboard", static_url_path="/dashboard")

    for key in ("API_SECRET_KEY", "JWT_SECRET_KEY"):
        if len(os.getenv(key, "").strip()) < 32:
            raise RuntimeError(f"Set {key} to a random key of at least 32 characters. See scripts/setup_env.py.")
    password = os.getenv("ADMIN_PASSWORD", "")
    if not os.getenv("OPERATOR_FILE") and not 12 <= len(password.encode()) <= 72:
        raise RuntimeError("Set ADMIN_PASSWORD to 12–72 bytes. See scripts/setup_env.py.")
    app.config["SECRET_KEY"] = os.environ["API_SECRET_KEY"]
    app.config["JSON_SORT_KEYS"] = False

    if os.getenv("TRUST_PROXY") == "1":
        # Only enable behind one trusted proxy that rewrites X-Forwarded-For.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

    logging.basicConfig(
        stream=sys.stdout,
        level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    from core.deployment import origin
    app.config["TARGET_URL"] = origin(os.getenv("TARGET_URL", "http://127.0.0.1:5001"))
    from core import upstream
    upstream.configure(app)
    mode = os.getenv("WAF_MODE", "enforce")
    if mode not in ("enforce", "shadow"):
        raise RuntimeError("WAF_MODE must be enforce or shadow")
    app.config["WAF_MODE"] = mode
    if mode == "shadow":
        app.logger.warning("SHADOW MODE active. Engine blocks will be forwarded.")

    from core.profile import configured
    configured()
    from api.policies import configure
    configure(app)
    from storage.db import init_db
    from api.audit import install
    install(app)
    init_db(app)
    from api.operations import configure_operations
    configure_operations(app)

    from api.routes import api_bp
    from api.auth import auth_bp, _VERSIONS
    from api import sso
    sso.configure(app, _VERSIONS)
    from api.proxy import proxy_bp

    app.register_blueprint(api_bp)
    app.register_blueprint(auth_bp)

    # Serve dashboard at /ui
    @app.route("/ui")
    @app.route("/ui/")
    def dashboard():
        return send_from_directory("dashboard", "index.html")

    app.register_blueprint(proxy_bp)   # catch-all — must be last

    return app


if __name__ == "__main__":
    host = os.getenv("WAF_HOST", "127.0.0.1")
    port = int(os.getenv("WAF_PORT", 5000))

    print(f"""
╔══════════════════════════════════════════════════════╗
║         🦉 NIGHTWATCH WAF — Starting Up             ║
╠══════════════════════════════════════════════════════╣
║  WAF Proxy   : http://{host}:{port}
║  Dashboard   : http://{host}:{port}/ui
║  Analysis API: http://{host}:{port}/api/
║  Database    : nightwatch.db (SQLite)
╚══════════════════════════════════════════════════════╝
    """)

    application = create_app()
    application.run(host=host, port=port, debug=False)
