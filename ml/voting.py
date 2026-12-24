"""Shared decision policy for native training and portable inference."""
# Soft voting weights — XGBoost and LightGBM weighted slightly higher
# because gradient boosting generally outperforms RF on tabular data
WEIGHTS = {
    "RandomForest": 0.30,
    "XGBoost":      0.35,
    "LightGBM":     0.35,
}

# Decision threshold — probability >= this → predict attack
ATTACK_THRESHOLD = 0.50


def vote(probs):
    # Weighted soft vote
    attack_prob = sum(probs[name] * WEIGHTS[name] for name in probs)

    # Individual votes
    votes = {name: ("attack" if prob >= 0.5 else "benign") for name, prob in probs.items()}

    # Agreement level
    attack_votes = sum(1 for v in votes.values() if v == "attack")
    if attack_votes == 3:
        agreement = "unanimous_attack"
    elif attack_votes == 0:
        agreement = "unanimous_benign"
    elif attack_votes == 2:
        agreement = "majority_attack"
    else:
        agreement = "majority_benign"

    label = "attack" if attack_prob >= ATTACK_THRESHOLD else "benign"

    return {
        "attack_probability":  round(attack_prob, 4),
        "label":               label,
        "model_probabilities": {k: round(v, 4) for k, v in probs.items()},
        "votes":               votes,
        "agreement":           agreement,
    }
