"""Benign editorial and catalog actions for the isolated SQL-rule rehearsal."""
from urllib.parse import urlencode


def exercise(visit, endpoint, headers):
    from benchmark.wordpress_sql_features import vector

    observations = []

    def observed(action, path, **kwargs):
        response = visit(action, path, **kwargs)
        prepared = response.request
        body = prepared.body or ""
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        features = vector({"method": prepared.method, "url": prepared.path_url, "body": body})
        observations.append({"action": action, "features": features})
        return response

    # Ordinary book titles containing a parenthesized edition or subtitle.
    for title in ("Sleep (paperback)", "Sleep (illustrated edition)", "Benchmark (annual review)"):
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
