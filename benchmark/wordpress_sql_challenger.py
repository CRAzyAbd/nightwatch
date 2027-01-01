"""Score the frozen advisory challenger."""
from benchmark.wordpress_sql_features import FEATURES


def probability(model, values):
    from math import exp

    if model["features"] != list(FEATURES):
        raise ValueError("Unexpected challenger feature order")
    logit = model["intercept"] + sum(w * ((x - m) / s) for w, x, m, s in
                                     zip(model["weights"], values, model["mean"], model["scale"], strict=True))
    return 1 / (1 + exp(-logit)) if logit >= 0 else exp(logit) / (1 + exp(logit))
