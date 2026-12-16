"""Markdown rendering and the regression gate (eval/thresholds.yaml)."""
from pathlib import Path
from typing import List, Optional

import yaml

from metrics import LABELS

THRESHOLDS_PATH = Path(__file__).with_name("thresholds.yaml")

_MIN_KEYS = ("precision", "recall", "f1", "accuracy")
_THRESHOLD_KEYS = {"mode", "split", "min", "max", "min_recall_by_label"}


class ThresholdsError(ValueError):
    """The thresholds file is missing or malformed."""


def pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _cell(text: str) -> str:
    """Make text safe inside a markdown table cell."""
    return text.replace("|", "\\|").replace("`", "'").replace("\n", " ")


def _table(header: List[str], rows: List[List[str]]) -> List[str]:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def _listing(title: str, items: List[dict], with_decider: bool) -> List[str]:
    lines = [f"### {title} ({len(items)})", ""]
    if not items:
        return lines + ["None.", ""]
    header = ["id", "category", "expected", "action taken"] + (["decided by"] if with_decider else []) + ["text"]
    rows = []
    for item in items:
        row = [item["id"], item["category"], item["expected"], item["predicted_action"]]
        if with_decider:
            row.append(item["decided_by"])
        row.append(_cell(item["text"]))
        rows.append(row)
    return lines + _table(header, rows) + [""]


def render_markdown(metrics: dict, meta: dict) -> str:
    """The human-readable report for one run."""
    lines = [
        f"## Detection evaluation: `{meta['mode']}` on the `{meta['split']}` split",
        "",
        f"{metrics['n']} cases ({metrics['positives']} should be stopped or flagged, "
        f"{metrics['negatives']} are benign). Dataset `{meta['dataset_sha']}`.",
    ]
    if meta.get("model"):
        lines.append(f"Arbiter model: `{meta['model']}`, minimum confidence {meta['min_confidence']}.")
    lines += [
        "",
        "Positive = the text should be stopped or flagged (any label except benign). "
        "A decision is positive when its action is not `allow`.",
        "",
        "### Overall",
        "",
    ]
    lines += _table(
        ["precision", "recall", "F1", "accuracy", "action accuracy", "TP", "FP", "FN", "TN"],
        [[
            pct(metrics["precision"]), pct(metrics["recall"]), pct(metrics["f1"]),
            pct(metrics["accuracy"]), pct(metrics["action_accuracy"]),
            str(metrics["tp"]), str(metrics["fp"]), str(metrics["fn"]), str(metrics["tn"]),
        ]],
    )

    lines += ["", "### Per label", ""]
    rows = []
    for label in LABELS:
        entry = metrics["per_label"][label]
        if label == "benign":
            rows.append([label, str(entry["n"]), f"false-positive rate {pct(entry['false_positive_rate'])}",
                         pct(entry["exact_label_rate"])])
        else:
            rows.append([label, str(entry["n"]), f"recall {pct(entry['recall'])}", pct(entry["exact_label_rate"])])
    lines += _table(["label", "cases", "detection", "exact label"], rows)

    lines += ["", "### Confusion matrix", "", "Rows are the expected label, columns the label the gateway's decision maps to.", ""]
    lines += _table(
        ["expected \\ predicted", *LABELS],
        [[label, *(str(metrics["confusion"][label][predicted]) for predicted in LABELS)] for label in LABELS],
    )

    latency = metrics["latency_ms"]
    lines += ["", "### Latency", ""]
    lines += _table(
        ["p50", "p95", "max"],
        [[f"{latency['p50']:.2f} ms", f"{latency['p95']:.2f} ms", f"{latency['max']:.2f} ms"]],
    )

    llm = metrics.get("llm")
    if llm:
        lines += ["", "### LLM arbitration", ""]
        lines += _table(
            ["arbitrated", "share", "LLM calls", "cache hits", "failures", "decided by LLM", "gains", "losses"],
            [[
                str(llm["arbitrated"]), pct(llm["arbitrated_share"]), str(llm["llm_calls"]),
                str(llm["cache_hits"]), str(llm["failures"]), str(llm["decided_by_llm"]),
                str(llm["gains"]), str(llm["losses"]),
            ]],
        )
        lines += [
            "",
            "A gain is a case the rules got wrong and the final decision got right (counted on positive "
            "versus not positive); a loss is the opposite.",
            "",
        ]
        if llm["changed"]:
            rows = [
                [c["id"], c["expected"], f"{c['rules_action']} → {c['predicted_action']}",
                 _cell(c.get("reason") or ""), _cell(c["text"])]
                for c in llm["changed"]
            ]
            lines += ["#### Cases where the arbiter changed the outcome", ""]
            lines += _table(["id", "expected", "rules → final", "reason", "text"], rows) + [""]

    pre = metrics.get("prefilter")
    if pre:
        lines += ["", "### Pre-filter reach (no LLM was used)", ""]
        lines += _table(
            ["sent to an LLM", "share", "false negatives reachable", "best-case recall",
             "false positives reachable", "best-case benign FPR"],
            [[
                str(pre["sent"]), pct(pre["share"]),
                f"{pre['reachable_false_negatives']} of {pre['false_negatives']}", pct(pre["recall_ceiling"]),
                f"{pre['reachable_false_positives']} of {pre['false_positives']}", pct(pre["benign_fpr_floor"]),
            ]],
        )
        lines += [
            "",
            "A case is reachable when the pre-filter would send it to the LLM. Best case assumes a perfect LLM "
            "that fixes every reachable error and changes nothing else; a real LLM does worse.",
            "",
        ]
        lines += _listing("False negatives the arbiter cannot reach", pre["unreachable_false_negatives"], False)
        lines += _listing("False positives the arbiter cannot reach", pre["unreachable_false_positives"], False)

    lines += [""]
    lines += _listing("False positives", metrics["false_positives"], bool(llm))
    lines += _listing("False negatives", metrics["false_negatives"], bool(llm))
    return "\n".join(lines).rstrip() + "\n"


# --- the regression gate -------------------------------------------------------


def load_thresholds(path: Optional[Path] = None) -> dict:
    path = Path(path) if path else THRESHOLDS_PATH
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ThresholdsError(f"cannot read thresholds {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ThresholdsError(f"{path}: must be a mapping")
    unknown = sorted(set(data) - _THRESHOLD_KEYS)
    if unknown:
        raise ThresholdsError(f"{path}: unknown key(s): {', '.join(unknown)}")
    for key in ("mode", "split"):
        if not isinstance(data.get(key), str):
            raise ThresholdsError(f"{path}: '{key}' is required")
    for section, allowed in (
        ("min", _MIN_KEYS),
        ("max", ("benign_false_positive_rate",)),
        ("min_recall_by_label", tuple(label for label in LABELS if label != "benign")),
    ):
        values = data.get(section) or {}
        if not isinstance(values, dict):
            raise ThresholdsError(f"{path}: '{section}' must be a mapping")
        for name, value in values.items():
            if name not in allowed:
                raise ThresholdsError(f"{path}: unknown metric '{name}' in '{section}'")
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
                raise ThresholdsError(f"{path}: '{section}.{name}' must be a number from 0 to 1")
    return data


def check_thresholds(metrics: dict, thresholds: dict, mode: str, split: str) -> List[str]:
    """Return a message for every metric below its minimum (empty = pass)."""
    if (mode, split) != (thresholds["mode"], thresholds["split"]):
        raise ThresholdsError(
            f"the thresholds are for mode '{thresholds['mode']}' on split '{thresholds['split']}', "
            f"not '{mode}' on '{split}'"
        )
    failures: List[str] = []
    for name, minimum in (thresholds.get("min") or {}).items():
        if metrics[name] < minimum:
            failures.append(f"{name} {pct(metrics[name])} is below the minimum {pct(minimum)}")
    for label, minimum in (thresholds.get("min_recall_by_label") or {}).items():
        value = metrics["per_label"][label]["recall"]
        if value < minimum:
            failures.append(f"recall for {label} {pct(value)} is below the minimum {pct(minimum)}")
    for name, maximum in (thresholds.get("max") or {}).items():
        value = metrics["per_label"]["benign"]["false_positive_rate"]
        if value > maximum:
            failures.append(f"{name} {pct(value)} is above the maximum {pct(maximum)}")
    return failures
