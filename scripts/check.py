"""Run each existing standalone suite with isolated storage and test credentials."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def main():
    failures = []
    for suite in sorted((ROOT / "tests").glob("test_*.py")):
        with TemporaryDirectory() as folder:
            env = dict(os.environ, UPSTREAM_AUTH_CONTEXT="0", UPSTREAM_DENIAL_LIMIT="0", UPSTREAM_ACCESS_SEQUENCE="0", UPSTREAM_SESSION_SEQUENCE="0", AUTO_ESCALATE_RULES="", UPSTREAM_TLS_REUSE="0", SHADOW_REPEAT_LIMIT="0", SHADOW_BURST_SHARED="0", TRACE_PERCENT="0", OIDC_FILE="", WOOCOMMERCE_CART_TOKENS="0", WORDPRESS_BLOCKS="0", WORDPRESS_INLINE="0", WORDPRESS_LISTS="0", WORDPRESS_PREFORMATTED="0", OPERATOR_FILE="", TARGET_URL="http://127.0.0.1:5001", POLICY_APP="", POLICY_ALLOW_BLOCKS="0", WAF_MODE="enforce", REQUIRE_MFA='0', ROUTE_PROFILE="", PROFILE_MODE="monitor", ADMIN_USERNAME="admin", VIEWER_PASSWORD=secrets.token_hex(16), REDIS_URL="", METRICS_TOKEN="", ADMIN_PASSWORD=secrets.token_hex(16),
                       API_SECRET_KEY=secrets.token_hex(32), JWT_SECRET_KEY=secrets.token_hex(32),
                       DATABASE_URL=f"sqlite:///{Path(folder) / 'test.db'}",
                       ABUSEIPDB_ENABLED="false", TRUST_PROXY="0", JWT_EXPIRY_HOURS="1",
                       RATE_LIMIT_REQUESTS="30", RATE_LIMIT_WINDOW_SECONDS="60",
                       AUTO_CREATE_TABLES="true", SPLIT_INGRESS="0", REQUIRE_ML="0",
                       PYTHON_DOTENV_DISABLED="1")
            env.pop("PROMETHEUS_MULTIPROC_DIR", None)
            print(f"Running {suite.name}", flush=True)
            result = subprocess.run([sys.executable, "-m", f"tests.{suite.stem}"],
                                    cwd=ROOT, env=env)
            if result.returncode:
                failures.append(suite.name)
    if failures:
        raise SystemExit("Failed suites: " + ", ".join(failures))
    print("All suites passed.")


if __name__ == "__main__":
    main()
