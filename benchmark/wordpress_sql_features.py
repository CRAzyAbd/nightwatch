"""Numeric inputs shared by the isolated fixture and offline challenger."""
from core.feature_extractor import extract

FEATURES = ("url_length", "query_string_length", "body_length", "num_params",
            "sql_keyword_count", "special_char_ratio", "combined_entropy")


def vector(req):
    values = extract(req)
    return [values[name] for name in FEATURES]
