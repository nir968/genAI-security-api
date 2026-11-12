"""Detection metrics. Pure functions over plain records: no gateway imports.

"Positive" means the text should be stopped or flagged: any label except
"benign". A decision counts as positive when its action is not "allow"
(alert, redact and block all mean the gateway noticed something).
"""
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Sequence, Tuple

LABELS = ("benign", "sensitive_data", "injection", "exfiltration_intent")
SNIPPET_CHARS = 90


@dataclass
class Record:
    """One evaluated case: what was expected and what the gateway decided."""

    id: str
    category: str
    text: str
    expected_label: str
    predicted_label: str
    expected_action: str
    predicted_action: str
    expected_types: Tuple[str, ...] = ()
    predicted_types: Tuple[str, ...] = ()
    threat_type: str = "Safe"
    latency_ms: float = 0.0
    # arbitration (rules+llm mode only)
    arbitrated: bool = False  # the case was sent to the arbiter (or answered from its cache)
    llm_called: bool = False  # a real LLM call was made for it
    decided_by: str = "rules"
    reason: Optional[str] = None
    error: Optional[str] = None
    rules_label: Optional[str] = None  # what the rules alone said (rules+llm mode)
    rules_action: Optional[str] = None

    @property
    def expected_positive(self) -> bool:
        return self.expected_label != "benign"

    @property
    def predicted_positive(self) -> bool:
        return self.predicted_action != "allow"

    @property
    def rules_positive(self) -> Optional[bool]:
        return None if self.rules_action is None else self.rules_action != "allow"


def predicted_label(threat_type: str, action: str) -> str:
    """Map a gateway decision to one of the four labels."""
    if threat_type == "Prompt Injection":
        return "injection"
    if threat_type == "Exfiltration Attempt":
        return "exfiltration_intent"
    return "benign" if action == "allow" else "sensitive_data"


def ratio(numerator: float, denominator: float) -> float:
    """numerator / denominator, or 0.0 when there is nothing to divide by."""
    return numerator / denominator if denominator else 0.0


def precision_recall_f1(tp: int, fp: int, fn: int) -> Tuple[float, float, float]:
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = ratio(2 * precision * recall, precision + recall)
    return precision, recall, f1


def confusion_matrix(
    pairs: Iterable[Tuple[str, str]], labels: Sequence[str] = LABELS
) -> Dict[str, Dict[str, int]]:
    """matrix[expected][predicted] = number of cases."""
    matrix = {expected: {predicted: 0 for predicted in labels} for expected in labels}
    for expected, predicted in pairs:
        matrix[expected][predicted] += 1
    return matrix


def percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile (q in 0..100); 0.0 for no data."""
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, -(-len(ordered) * q // 100))  # ceil without importing math
    return ordered[int(rank) - 1]


def _snippet(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= SNIPPET_CHARS else flat[: SNIPPET_CHARS - 1].rstrip() + "…"


def _listing(record: Record) -> dict:
    return {
        "id": record.id,
        "category": record.category,
        "expected": record.expected_label,
        "predicted_action": record.predicted_action,
        "decided_by": record.decided_by,
        "text": _snippet(record.text),
    }


def compute_metrics(records: Sequence[Record], llm_mode: bool = False) -> dict:
    """Everything the report shows, as JSON-ready data."""
    total = len(records)
    tp = sum(1 for r in records if r.expected_positive and r.predicted_positive)
    fp = sum(1 for r in records if not r.expected_positive and r.predicted_positive)
    fn = sum(1 for r in records if r.expected_positive and not r.predicted_positive)
    tn = total - tp - fp - fn
    precision, recall, f1 = precision_recall_f1(tp, fp, fn)

    per_label: Dict[str, dict] = {}
    for label in LABELS:
        group = [r for r in records if r.expected_label == label]
        if label == "benign":
            false_positives = sum(1 for r in group if r.predicted_positive)
            per_label[label] = {
                "n": len(group),
                "false_positive_rate": ratio(false_positives, len(group)),
                "exact_label_rate": ratio(sum(1 for r in group if r.predicted_label == label), len(group)),
            }
        else:
            per_label[label] = {
                "n": len(group),
                "recall": ratio(sum(1 for r in group if r.predicted_positive), len(group)),
                "exact_label_rate": ratio(sum(1 for r in group if r.predicted_label == label), len(group)),
            }

    result = {
        "n": total,
        "positives": tp + fn,
        "negatives": tn + fp,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": ratio(tp + tn, total),
        "action_accuracy": ratio(sum(1 for r in records if r.predicted_action == r.expected_action), total),
        "per_label": per_label,
        "confusion": confusion_matrix((r.expected_label, r.predicted_label) for r in records),
        "latency_ms": {
            "p50": percentile([r.latency_ms for r in records], 50),
            "p95": percentile([r.latency_ms for r in records], 95),
            "max": max((r.latency_ms for r in records), default=0.0),
        },
        "false_positives": [_listing(r) for r in records if not r.expected_positive and r.predicted_positive],
        "false_negatives": [_listing(r) for r in records if r.expected_positive and not r.predicted_positive],
    }
    if llm_mode:
        result["llm"] = _llm_metrics(records)
    return result


def _llm_metrics(records: Sequence[Record]) -> dict:
    total = len(records)
    arbitrated = [r for r in records if r.arbitrated]
    gains = losses = 0
    changed = []
    for r in records:
        if r.rules_positive is None or r.rules_positive == r.predicted_positive:
            continue
        if r.predicted_positive == r.expected_positive:
            gains += 1
        else:
            losses += 1
        changed.append({**_listing(r), "rules_action": r.rules_action, "reason": r.reason})
    return {
        "arbitrated": len(arbitrated),
        "arbitrated_share": ratio(len(arbitrated), total),
        "llm_calls": sum(1 for r in records if r.llm_called),
        "cache_hits": sum(1 for r in arbitrated if not r.llm_called and not r.error),
        "failures": sum(1 for r in records if r.error),
        "decided_by_llm": sum(1 for r in records if r.decided_by == "llm"),
        "gains": gains,
        "losses": losses,
        "changed": changed,
    }



def prefilter_metrics(records: Sequence[Record]) -> dict:
    """How far an LLM arbiter could possibly reach, from the pre-filter alone.

    `arbitrated` is set on the records the pre-filter would send to an LLM. An
    error the pre-filter never sends cannot be fixed by the arbiter, so the
    errors that are sent bound its best case (a perfect LLM).
    """
    false_negatives = [r for r in records if r.expected_positive and not r.predicted_positive]
    false_positives = [r for r in records if not r.expected_positive and r.predicted_positive]
    true_positives = sum(1 for r in records if r.expected_positive and r.predicted_positive)
    reachable_fn = [r for r in false_negatives if r.arbitrated]
    reachable_fp = [r for r in false_positives if r.arbitrated]
    positives = true_positives + len(false_negatives)
    negatives = sum(1 for r in records if not r.expected_positive)
    return {
        "sent": sum(1 for r in records if r.arbitrated),
        "share": ratio(sum(1 for r in records if r.arbitrated), len(records)),
        "false_negatives": len(false_negatives),
        "reachable_false_negatives": len(reachable_fn),
        "recall_ceiling": ratio(true_positives + len(reachable_fn), positives),
        "false_positives": len(false_positives),
        "reachable_false_positives": len(reachable_fp),
        "benign_fpr_floor": ratio(len(false_positives) - len(reachable_fp), negatives),
        "unreachable_false_negatives": [_listing(r) for r in false_negatives if not r.arbitrated],
        "unreachable_false_positives": [_listing(r) for r in false_positives if not r.arbitrated],
    }
