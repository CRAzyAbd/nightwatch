"""Benign editorial and catalog actions for the isolated SQL-rule rehearsal."""
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlencode

from benchmark.wordpress_sql_challenger import probability


def exercise(visit, endpoint, headers):
    from benchmark.wordpress_sql_features import vector

    observations = []
    model = None
    titles = ("Sleep (paperback)", "Sleep (illustrated edition)", "Benchmark (annual review)")
    if os.getenv("WP_SQL_CHALLENGER") == "1":
        raw = Path(__file__).with_name("wordpress-sql-challenger.json").read_bytes()
        model = json.loads(raw)
        digest = hashlib.sha256(raw).hexdigest()
        titles = ("Sleep (large print edition)", "Benchmark (field handbook)", "Sleep (winter anthology)")

    def observed(action, path, **kwargs):
        response = visit(action, path, **kwargs)
        prepared = response.request
        body = prepared.body or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        features = vector({"method": prepared.method, "url": prepared.path_url, "body": body})
        row = {"action": action, "features": features}
        if model is not None:
            score = probability(model, features)
            row.update(score=score, proposed_review=score < model["review_below"], bundle_sha256=digest)
        observations.append(row)
        return response

    # Ordinary book titles containing a parenthesized edition or subtitle.
    for title in titles:
        draft = observed("sql_title", endpoint, json={"title": title}, headers=headers).json()
        if draft["status"] != "draft":
            raise RuntimeError("Expected private fixture draft")
        read = visit("sql_read", endpoint + "&context=edit", headers=headers).json()
        if read["title"]["raw"] != title:
            raise RuntimeError("Draft title readback differs")
        for action, route in (("sql_search", "/wp/v2/posts"), ("sql_catalog", "/wc/store/v1/products")):
            path = "/?" + urlencode({"rest_route": route, "search": title})
            if observed(action, path).json() != []:
                raise RuntimeError("Expected empty public search results for private fixture title")
    return observations
