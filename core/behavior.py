"""Advisory response triage. Never feed this score back into enforcement."""

# One contribution per family. Related counters must not inflate the score.
FAMILIES = (
    (("allowed_after_denials", 60), ("denied_success", 60), ("repeated_denial", 45), ("denial", 10)),
    (("source_burst", 30), ("route_burst", 20), ("repeat", 15)),
    (("string_length_review", 15),),
    (("ml_review", 10),),
)


def priority(signals):
    contributions = {}
    for family in FAMILIES:
        for reason, weight in family:
            if signals.get(reason) is True:
                contributions[reason] = weight
                break
    score = min(100, sum(contributions.values()))
    band = "urgent" if score >= 60 else "review" if score >= 30 else "low" if score else "quiet"
    return dict(score=score, band=band, contributions=contributions)
