"""Risk score calculation for PhishGuard AI

This module defines how the four heuristic vectors (domain, URL, content, attachment)
are combined with the machine‑learning classifier score to produce a final risk
score for an email.

The approach is deliberately simple – a weighted linear combination – but the
weights can be tuned experimentally (e.g., via grid‑search on a validation set).
"""

from dataclasses import dataclass
from typing import Dict

@dataclass
class EmailFeatures:
    domain_score: float   # e.g., 0‑1 based on domain reputation
    url_score: float      # 0‑1 based on suspicious URL heuristics
    content_score: float  # 0‑1 based on content analysis (spam keywords, etc.)
    attachment_score: float  # 0‑1 based on attachment risk (executable, macro)
    ml_score: float       # 0‑1 probability from the classifier (phishing prob)

# Default weights – sum to 1.0 for interpretability. Adjust as needed.
DEFAULT_WEIGHTS = {
    "domain": 0.20,
    "url": 0.20,
    "content": 0.20,
    "attachment": 0.20,
    "ml": 0.20,
}

def compute_risk(features: EmailFeatures, weights: Dict[str, float] = None) -> float:
    """Return a final risk score in the range [0, 1].

    Parameters
    ----------
    features: EmailFeatures
        Pre‑computed heuristic scores.
    weights: dict | None
        Optional custom weights. Missing keys fall back to ``DEFAULT_WEIGHTS``.
        The values do not need to sum to 1 – they are normalised internally.
    """
    w = DEFAULT_WEIGHTS.copy()
    if weights:
        w.update(weights)
    # Normalise so total weight = 1
    total = sum(w.values())
    for k in w:
        w[k] /= total

    risk = (
        w["domain"] * features.domain_score +
        w["url"] * features.url_score +
        w["content"] * features.content_score +
        w["attachment"] * features.attachment_score +
        w["ml"] * features.ml_score
    )
    # Clip to [0, 1] for safety
    return max(0.0, min(1.0, risk))

# Example usage (remove before production):
if __name__ == "__main__":
    sample = EmailFeatures(
        domain_score=0.7,
        url_score=0.4,
        content_score=0.6,
        attachment_score=0.2,
        ml_score=0.85,
    )
    print(f"Risk = {compute_risk(sample):.3f}")

