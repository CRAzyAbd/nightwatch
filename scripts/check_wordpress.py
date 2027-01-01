"""Run a disposable, private WordPress shadow pilot. No host credentials or mounts."""
import argparse
import hashlib
from http.client import IncompleteRead
import json
from math import ceil
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


WOO = "11.4.1"
DIGEST = "6070f03b539574e8f74e1fecbe46f310f8319bdc5b75e67f2c080c1f0834b478"


# GitHub and WordPress.org package the same 5,701 files with different ZIP metadata.
RELEASE_DIGEST = "33059bd2dec09c0574a876d29f2a03f990ab01a778d95acd086d45ff6cad298b"


def download():
    for delay in (2, 5, 10, None):
        try:
            if delay is None:
                url = f"https://github.com/woocommerce/woocommerce/releases/download/{WOO}/woocommerce.zip"
                digest = RELEASE_DIGEST
            else:
                url = f"https://downloads.wordpress.org/plugin/woocommerce.{WOO}.zip"
                digest = DIGEST
            with urlopen(url, timeout=90) as r:
                data = r.read(64 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != digest:
                raise RuntimeError("Unexpected WooCommerce package")
            return data
        except HTTPError as error:
            error.close()
            if delay is None or error.code not in (408, 500, 502, 503, 504):
                raise
        except (TimeoutError, ConnectionError, IncompleteRead, URLError) as error:
            if delay is None or isinstance(error, URLError) and not isinstance(error.reason, (TimeoutError, ConnectionError)):
                raise
        print(f"Temporary WooCommerce download failure. Retrying in {delay}s.", file=sys.stderr)
        sleep(delay)


def plugin(folder, local):
    if local is None:
        local = folder / "woocommerce.zip"
        data = download()
        with local.open("xb") as output:
            output.write(data)
        return local
    with local.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() not in (DIGEST, RELEASE_DIGEST):
            raise RuntimeError("Unexpected WooCommerce package")
    return local


def store_cli(run, php):
    return run("run", "--rm", "--no-deps", "-T", "--entrypoint", "php", "shop",
               "-d", "memory_limit=384M", "/usr/local/bin/wp", "eval", php, capture=True).strip()


def https_catalog(run, checkout=False, reuse_first=False, profile_order=False, profile_db_server=False, trace_metadata=False):
    # Install a one-day certificate inside this project's disposable Apache container.
    setup = """set -eu
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=wordpress \\
    -addext subjectAltName=DNS:wordpress -keyout /tmp/store.key -out /tmp/store.crt 2>/dev/null
cat >/etc/apache2/sites-available/catalog-tls.conf <<'SITE'
<VirtualHost *:443>
    ServerName wordpress
    DocumentRoot /var/www/html
    SSLEngine on
    SSLCertificateFile /tmp/store.crt
    SSLCertificateKeyFile /tmp/store.key
    CustomLog /tmp/catalog-connections "%q %k %>s"
</VirtualHost>
SITE
a2enmod ssl >/dev/null
a2ensite catalog-tls >/dev/null
apachectl -t
apachectl -k graceful
cat /tmp/store.crt
"""
    if checkout:
        setup = setup.replace('"%q %k %>s"', '"%q %k %>s %D"')
    if profile_order:
        fixture = ROOT / "benchmark/fixtures"
        with (fixture / "order-profile.php").open("rb") as source:
            run("exec", "-T", "wordpress", "sh", "-ec", "cat > /tmp/order-profile.php", source=source)
        with (fixture / "instrument-checkout.php").open("rb") as source:
            run("exec", "-T", "wordpress", "php", source=source)
        setup = setup.replace("    SSLEngine on", "    php_admin_value auto_prepend_file /tmp/order-profile.php\n    SSLEngine on")
    if trace_metadata:
        with (fixture / "metadata-trace.php").open("rb") as source:
            run("exec", "-T", "wordpress", "sh", "-ec", "cat > /tmp/metadata-trace.php", source=source)
        with (fixture / "instrument-fields.php").open("rb") as source:
            run("exec", "-T", "wordpress", "php", source=source)
        setup = setup.replace("    SSLEngine on", "    SetEnv NW_FIXTURE_METADATA 1\n    SSLEngine on")
    if profile_db_server:
        setup = setup.replace("    SSLEngine on", "    SetEnv NW_FIXTURE_DB_PROFILE 1\n    SSLEngine on")
    cert = run("exec", "-T", "wordpress", "sh", "-ec", setup, capture=True)
    args = []
    if checkout:
        product = int(store_cli(run, """
            $products = wc_get_products(["limit"=>2]);
            if (count($products) !== 1) { exit(1); }
            $p = $products[0]; $p->set_virtual(true); $p->save();
            update_option("woocommerce_cod_settings", ["enabled"=>"yes","enable_for_virtual"=>"yes"]);
            update_option("woocommerce_enable_guest_checkout", "yes");
            echo $p->get_id();
        """))
        args.append(str(product))
        if reuse_first:
            args.append("--reuse-first")
    with TemporaryDirectory() as tmp:
        trust = Path(tmp) / "store.crt"
        trust.write_text(cert)
        with trust.open("rb") as stream:
            raw = run("run", "--rm", "--no-deps", "-T", "probe", "python", "-m",
                      "benchmark.wordpress_https", *args, capture=True, source=stream)
    windows = json.loads(raw)
    access = run("exec", "-T", "wordpress", "cat", "/tmp/catalog-connections", capture=True)
    rows = [line.split() for line in access.splitlines()]
    if len(rows) != sum(window["requests"] for window in windows):
        raise RuntimeError("TLS access log count mismatch")
    if checkout:
        report = verify_checkout(run, windows, rows, product)
        if profile_order:
            profile = run("exec", "-T", "wordpress", "cat", "/tmp/nw-order-profile.jsonl", capture=True)
            report["order_profile"] = summarize_order_profile(profile, windows, profile_db_server, trace_metadata)
        return report
    for window in windows:
        query = f"?rest_route=/wc/store/v1/products&window={window['window']}"
        hits = [(int(sequence), status) for route, sequence, status in rows if route == query]
        if len(hits) != window["requests"] or any(status != "200" for _, status in hits):
            raise RuntimeError("Unexpected TLS catalog access")
        window["connections"] = sum(sequence == 0 for sequence, _ in hits)
        if (window["connections"] == window["requests"]) == window["reuse"]:
            raise RuntimeError("TLS connection reuse disagrees with configuration")
    return windows


def reconcile_metadata(writes, groups, totals):
    seen = set()
    for family, count in (("insert_order_meta", 8), ("insert_item_meta", 9)):
        events = [event for event in writes if event[0] == family]
        if (len(events) != count or groups[family]["queries"] != count
                or abs(sum(e[4] for e in events) - groups[family]["sql_ms"]) > 0.001):
            raise RuntimeError("Metadata inserts do not reconcile")
        for table, field, origin, writer, elapsed in events:
            if "unmapped" in (field, origin, writer) or (table, field) in seen:
                raise RuntimeError(f"Unmapped or repeated fixture field: {table} {field} {origin} {writer}")
            seen.add((table, field))
            entry = totals.setdefault((table, field, origin, writer), [0, 0.0])
            entry[0] += 1
            entry[1] += elapsed
    if len(seen) != len(writes):
        raise RuntimeError("Unexpected metadata event")


def summarize_order_profile(raw, windows, server=False, trace_metadata=False):
    expected = {(w["window"], i): w["reuse"] for w in windows for i in range(w["orders"])}
    intervals = {False: {}, True: {}}
    query_groups = {False: {}, True: {}}
    server_samples = {False: [], True: []}
    metadata = {False: {}, True: {}}
    item_reads = {False: {}, True: {}}
    for line in raw.splitlines():
        row = json.loads(line)
        key = row["window"], row["sample"]
        if key not in expected:
            raise RuntimeError("Duplicate or unknown checkout profile")
        reuse = expected.pop(key)
        bucket = intervals[reuse]
        request = row["php_request"]
        draft = row["create_order_from_cart"]
        for metric in ("wall_ms", "cpu_ms", "sql_ms", "queries"):
            if not 0 <= draft[metric] <= request[metric] or request[metric] <= 0:
                raise RuntimeError("Invalid nested checkout measurements")
        if draft["queries"] < 1:
            raise RuntimeError("Missing draft query measurements")
        if server:
            db = row.get("mariadb", {})
            if db.get("queries") != draft["queries"] or db.get("statement_ms", 0) <= 0:
                raise RuntimeError("MariaDB statement history did not match the draft query trace")
            server_samples[reuse].append((db["statement_ms"], draft["sql_ms"]))
        groups = row["draft_query_groups"]
        if trace_metadata:
            writes = row.get("metadata_writes", [])
            reconcile_metadata(writes, groups, metadata[reuse])
            fields = {w[1] for w in writes if w[0] == "insert_item_meta"}
            reads = row["item_metadata_reads"]
            if sorted(f for f, kind, _ in reads if kind == "existing_ids") != sorted(fields):
                raise RuntimeError("Expected one existence lookup for each new line-item field")
            for field, kind, elapsed in reads:
                if field not in fields or kind not in {"existing_ids", "cache_fill"} or elapsed < 0:
                    raise RuntimeError("Unexpected item metadata read")
                entry = item_reads[reuse].setdefault((field, kind), [0, 0.0])
                entry[0] += 1
                entry[1] += elapsed
        if (sum(v["queries"] for v in groups.values()) != draft["queries"]
                or abs(sum(v["sql_ms"] for v in groups.values()) - draft["sql_ms"]) > 0.001):
            raise RuntimeError("Draft query groups do not reconcile")
        for label, counters in groups.items():
            if not re.fullmatch(r"select|transaction|other|(insert|replace|update|delete)_(order|order_meta|items|item_meta|posts|post_meta|options|other)", label):
                raise RuntimeError("Unexpected query group")
            total = query_groups[reuse].setdefault(label, {"queries": 0, "sql_ms": 0.0})
            total["queries"] += counters["queries"]
            total["sql_ms"] += counters["sql_ms"]
        for name, values in (("php_request", request), ("create_order_from_cart", draft)):
            bucket.setdefault(name, []).append(values)
    if expected:
        raise RuntimeError("Incomplete checkout profiles")
    result = []
    for reuse, phases in intervals.items():
        summary = {"reuse": reuse}
        for phase, rows in phases.items():
            measures = {}
            for metric in ("wall_ms", "cpu_ms", "sql_ms", "queries"):
                values = sorted(row[metric] for row in rows)
                measures[metric] = {f"p{p}": round(values[ceil(p * len(values) / 100) - 1], 3)
                                    for p in (50, 95)}
            measures["samples"] = len(rows)
            measures["sql_wall_percent"] = round(100 * sum(r["sql_ms"] for r in rows)
                                                 / sum(r["wall_ms"] for r in rows), 2)
            summary[phase] = measures
        groups = query_groups[reuse]
        for counters in groups.values():
            counters["sql_ms"] = round(counters["sql_ms"], 3)
        if server:
            samples = server_samples[reuse]
            summary["mariadb_draft"] = percentiles([duration for duration, _ in samples])
            summary["mariadb_draft"]["percent_of_wpdb_time"] = round(
                100 * sum(duration for duration, _ in samples) / sum(sql for _, sql in samples), 2)
        if trace_metadata:
            summary["item_metadata_reads"] = [dict(field=k[0], operation=k[1], queries=v[0], sql_ms=round(v[1], 3))
                                              for k, v in sorted(item_reads[reuse].items())]
            summary["metadata_writes"] = [dict(table=k[0], field=k[1], origin=k[2], writer=k[3],
                                                inserts=v[0], sql_ms=round(v[1], 3))
                                           for k, v in sorted(metadata[reuse].items())]
        summary["draft_query_groups"] = groups
        result.append(summary)
    return result


def percentiles(samples):
    ordered = sorted(samples)
    return {"samples": len(ordered), **{f"p{p}_ms": round(ordered[ceil(p*len(ordered)/100)-1], 3)
                                       for p in (50, 95)}}


def paired_summary(pairs):
    slowest = sorted(pairs, reverse=True)[:ceil(len(pairs)/20)]
    return {**percentiles([elapsed for elapsed, _ in pairs]),
            "apache": percentiles([apache for _, apache in pairs]),
            "tail_samples": len(slowest),
            "tail_apache_percent": round(100 * sum(apache for _, apache in slowest)
                                        / sum(elapsed for elapsed, _ in slowest), 2)}


def verify_checkout(run, windows, rows, product):
    receipts = []
    timings = {False: {}, True: {}}
    access = {query: (int(seq), status, int(duration)/1000) for query, seq, status, duration in rows}
    if len(access) != len(rows):
        raise RuntimeError("Repeated fixture request")
    for window in windows:
        orders = window.pop("receipts")
        samples = window.pop("samples")
        receipts.extend(orders)
        window["orders"] = len(orders)
        window["connections"] = {}
        window["stages"] = {}
        for route, action, status in (("cart", "open_cart", "200"), ("cart", "read_cart", "200"),
                                      ("cart/add-item", "add_item", "201"), ("checkout", "checkout", "200")):
            values = samples[action]
            if len(values) != len(orders):
                raise RuntimeError("Missing stage timings")
            query = f"?rest_route=/wc/store/v1/{route}&window={window['window']}&step={action}"
            pairs = []
            fresh = 0
            for i, elapsed in enumerate(values):
                sequence, code, apache_ms = access.pop(f"{query}&sample={i}")
                if code != status or apache_ms < 0 or elapsed <= 0:
                    raise RuntimeError(f"Unexpected access record for {action}")
                fresh += sequence == 0
                pairs.append((elapsed, apache_ms))
            eligible = window["reuse"] and action == "open_cart"
            if (eligible and not 0 < fresh < len(orders)) or (not eligible and fresh != len(orders)):
                raise RuntimeError(f"Unexpected connection count for {action}")
            window["connections"][action] = fresh
            window["stages"][action] = paired_summary(pairs)
            timings[window["reuse"]].setdefault(action, []).extend(pairs)
    if access:
        raise RuntimeError("Unexpected additional access records")

    stored = json.loads(store_cli(run, """
        $rows = [];
        foreach (wc_get_orders(["limit"=>-1, "type"=>"shop_order", "status"=>array_keys(wc_get_order_statuses())]) as $o) {
            $items = array_values($o->get_items());
            if (count($items) !== 1 || $o->get_status() !== "processing" || $o->get_payment_method() !== "cod")
                { exit(1); }
            $item = $items[0];
            if ($item->get_product_id() !== PRODUCT || (float)$o->get_total() !== 12.5*$item->get_quantity())
                { exit(1); }
            $rows[] = [$o->get_id(), $o->get_billing_email(), $item->get_quantity()];
        }
        echo wp_json_encode($rows);
    """.replace("PRODUCT", str(product))))
    if sorted(receipts) != sorted(stored) or len({r[0] for r in receipts}) != len(receipts):
        raise RuntimeError("Order reconciliation failed")
    summaries = [{"reuse": reuse, "stages": {action: paired_summary(pairs) for action, pairs in stages.items()}}
                 for reuse, stages in timings.items()]
    return {"windows": windows, "summary": summaries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--item-writes", action="store_true", help="Exercise product-line persistence in complex drafts with --shop")
    mode.add_argument("--https-checkout", action="store_true", help="Measure synthetic cart and offline checkout operations with --shop")
    mode.add_argument("--https-catalog", action="store_true", help="Compare upstream TLS reuse on private catalog reads with --shop")
    mode.add_argument("--concurrent", action="store_true", help="Six local visitors and isolated carts")
    mode.add_argument("--sustained", action="store_true", help="Nine paced six-client windows with --shop")
    mode.add_argument("--endurance", action="store_true", help="18 paced store windows with resource sampling")
    mode.add_argument("--long-run", action="store_true", help="27 paced store windows over at least 15 minutes")
    mode.add_argument("--scale", action="store_true", help="Compare 6, 12 and 24 local clients with --shop")
    mode.add_argument("--compare", action="store_true", help="Compare two shadow profiles on the same scripted actions")
    mode.add_argument("--sql-challenger", action="store_true", help="Observe frozen challenger scores in a fresh private fixture")
    mode.add_argument("--sql-validation", action="store_true", help="Validate SQL-rule matches on private editorial and search actions")
    mode.add_argument("--soak", action="store_true", help="Repeat 900 read and heartbeat checks over five minutes")
    parser.add_argument("--trace-metadata", action="store_true", help="Trace draft metadata fields and callers with --profile-order")
    parser.add_argument("--profile-db-server", action="store_true", help="Match MariaDB session statement times to the draft query trace with --profile-order")
    parser.add_argument("--profile-order", action="store_true", help="Measure PHP and wpdb time during HTTPS checkout and draft creation")
    parser.add_argument("--candidate-first", action="store_true", help="Reverse the new-item comparison order")
    parser.add_argument("--reuse-first", action="store_true", help="Reverse the checkout comparison order")
    parser.add_argument("--pool", action="store_true", help="Reuse up to 24 idle connections on this fixture")
    parser.add_argument("--shop", action="store_true", help="Add WooCommerce and an editor workflow")
    parser.add_argument("--zip", type=Path, help="Use the pinned plugin ZIP from a private local cache")
    args = parser.parse_args()
    if (args.sql_validation or args.sql_challenger) and not args.shop:
        parser.error("SQL rehearsals require --shop")
    if args.candidate_first and not args.item_writes:
        parser.error("--candidate-first requires --item-writes")
    if args.item_writes and not args.shop:
        parser.error("--item-writes requires --shop")
    if args.trace_metadata and not args.profile_order:
        parser.error("--trace-metadata requires --profile-order")
    if args.profile_db_server and not args.profile_order:
        parser.error("--profile-db-server requires --profile-order")
    if args.profile_order and not args.https_checkout:
        parser.error("--profile-order requires --https-checkout")
    if args.reuse_first and not args.https_checkout:
        parser.error("--reuse-first requires --https-checkout")
    if (args.https_catalog or args.https_checkout) and (not args.shop or args.pool):
        parser.error("HTTPS comparisons require --shop and control their own transport settings")
    if args.long_run and not args.shop:
        parser.error("--long-run requires --shop")
    if args.endurance and not args.shop:
        parser.error("--endurance requires --shop")
    if args.scale and not args.shop:
        parser.error("--scale requires --shop")
    if args.sustained and not args.shop:
        parser.error("--sustained requires --shop")
    if args.zip and not args.shop:
        parser.error("--zip requires --shop")
    project = "nw-wp-" + secrets.token_hex(8)
    env = dict(os.environ, WP_POOL_SIZE="24" if args.pool else "0",
               WP_CONCURRENT="1" if args.concurrent or args.sustained or args.endurance or args.long_run or args.scale else "0",
               WP_SCALE="1" if args.scale else "0", WP_QUOTA="3400" if args.scale else "500",
               WP_SUSTAINED="long" if args.long_run else "extended" if args.endurance else "1" if args.sustained else "0",
               WP_SQL_VALIDATION="1" if args.sql_validation or args.sql_challenger else "0",
               WP_SQL_CHALLENGER="1" if args.sql_challenger else "0",
               WP_COMPARE="1" if args.compare else "0",
               WP_SOAK="1" if args.soak else "0", EDITOR_PASSWORD="",
               FIXTURE_PASSWORD=secrets.token_hex(24), FIXTURE_ROOT=secrets.token_hex(24))
    base = ["docker", "compose", "--env-file", os.devnull, "-p", project, "-f", "compose.wordpress.yml"]

    def run(*args, capture=False, source=None):
        return subprocess.run(base + list(args), cwd=ROOT, env=env, stdin=source, check=True, text=True,
                              stdout=subprocess.PIPE if capture else sys.stderr).stdout

    try:
        run("build", "probe")
        run("up", "-d", "--wait", "--wait-timeout", "180", "db", "wordpress")
        version = run("run", "--rm", "--no-deps", "-T", "install", capture=True).strip().splitlines()[-1]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise RuntimeError("Unexpected WordPress version")
        if args.shop:
            env["EDITOR_PASSWORD"] = secrets.token_hex(24)
            with TemporaryDirectory() as folder:
                with plugin(Path(folder), args.zip).open("rb") as package:
                    run("run", "--rm", "--no-deps", "-T", "shop", source=package)
        result = run("run", "--rm", "--no-deps", "-T", "probe", capture=True)
        report = json.loads(result.strip().splitlines()[-1])
        report["wordpress_version"] = version
        report["upstream_pool_size"] = int(env["WP_POOL_SIZE"])
        if args.item_writes:
            with (ROOT / "benchmark/fixtures/install-item-candidate.php").open("rb") as installer:
                run("exec", "-T", "wordpress", "php", source=installer)
            with (ROOT / "benchmark/fixtures/item-write-trial.php").open("rb") as fixture:
                raw = run("run", "--rm", "--no-deps", "-T", "-e", f"NW_CANDIDATE_FIRST={int(args.candidate_first)}", "--entrypoint", "sh", "shop", "-ec",
                          "cat > /tmp/item-write-trial.php; exec php -d memory_limit=384M /usr/local/bin/wp eval-file /tmp/item-write-trial.php",
                          capture=True, source=fixture)
            report["item_writes"] = json.loads(raw.strip().splitlines()[-1])
        if args.https_checkout or args.https_catalog:
            report["https_checkout" if args.https_checkout else "https_catalog"] = https_catalog(run, args.https_checkout, args.reuse_first, args.profile_order, args.profile_db_server, args.trace_metadata)
        if args.shop:
            report["woocommerce_version"] = WOO
    finally:
        run("down", "--volumes", "--rmi", "local", "--timeout", "10")
    print(json.dumps(report, sort_keys=True, indent=2))
    if report["benign"]["BLOCK"]:
        raise SystemExit("Unexpected would-block on benign WordPress traffic")


if __name__ == "__main__":
    main()
