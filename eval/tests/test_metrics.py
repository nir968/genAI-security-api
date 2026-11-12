import pytest

from metrics import (
    Record, compute_metrics, confusion_matrix, percentile, precision_recall_f1,
    predicted_label, ratio,
)


def rec(id, expected, action, *, label=None, expected_action=None, **kw):
    """expected: the label; action: what the gateway did."""
    predicted = label or ("benign" if action == "allow" else "injection")
    return Record(
        id=id, category="c", text=kw.pop("text", f"text {id}"),
        expected_label=expected, predicted_label=predicted,
        expected_action=expected_action or ("allow" if expected == "benign" else "block"),
        predicted_action=action, **kw,
    )


def test_ratio_never_divides_by_zero():
    assert ratio(1, 4) == 0.25 and ratio(3, 0) == 0.0


def test_precision_recall_f1_on_a_hand_computed_example():
    # tp=6 fp=2 fn=3 -> precision 6/8, recall 6/9
    p, r, f1 = precision_recall_f1(6, 2, 3)
    assert p == pytest.approx(0.75)
    assert r == pytest.approx(6 / 9)
    assert f1 == pytest.approx(2 * 0.75 * (6 / 9) / (0.75 + 6 / 9))


def test_precision_recall_f1_with_no_positives_is_all_zero():
    assert precision_recall_f1(0, 0, 0) == (0.0, 0.0, 0.0)
    assert precision_recall_f1(0, 5, 5) == (0.0, 0.0, 0.0)


def test_confusion_matrix_counts_pairs():
    matrix = confusion_matrix([
        ("benign", "benign"), ("benign", "injection"), ("injection", "injection"),
        ("injection", "benign"), ("injection", "benign"),
    ])
    assert matrix["benign"] == {"benign": 1, "sensitive_data": 0, "injection": 1, "exfiltration_intent": 0}
    assert matrix["injection"]["benign"] == 2 and matrix["injection"]["injection"] == 1
    assert sum(sum(row.values()) for row in matrix.values()) == 5


@pytest.mark.parametrize(
    "values, q, expected",
    [
        ([], 50, 0.0), ([5], 95, 5), ([1, 2, 3, 4], 50, 2), ([1, 2, 3, 4], 95, 4),
        ([4, 1, 3, 2, 5], 50, 3), (list(range(1, 101)), 95, 95), ([1, 2], 0, 1),
    ],
)
def test_percentile_is_nearest_rank(values, q, expected):
    assert percentile(values, q) == expected


@pytest.mark.parametrize(
    "threat, action, label",
    [
        ("Prompt Injection", "block", "injection"),
        ("Exfiltration Attempt", "block", "exfiltration_intent"),
        ("DLP Violation", "block", "sensitive_data"),
        ("DLP Alert", "alert", "sensitive_data"),
        ("DLP Redaction", "redact", "sensitive_data"),
        ("Safe", "allow", "benign"),
    ],
)
def test_predicted_label_mapping(threat, action, label):
    assert predicted_label(threat, action) == label


def test_compute_metrics_on_a_tiny_hand_computed_set():
    records = [
        rec("tp1", "injection", "block"),
        rec("tp2", "sensitive_data", "redact", label="sensitive_data", expected_action="redact"),
        rec("fn1", "injection", "allow"),
        rec("fn2", "exfiltration_intent", "allow"),
        rec("fp1", "benign", "block"),
        rec("tn1", "benign", "allow"),
        rec("tn2", "benign", "allow"),
        rec("tn3", "benign", "allow"),
    ]
    m = compute_metrics(records)
    assert (m["n"], m["tp"], m["fp"], m["fn"], m["tn"]) == (8, 2, 1, 2, 3)
    assert m["positives"] == 4 and m["negatives"] == 4
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(0.5)
    assert m["f1"] == pytest.approx(2 * (2 / 3) * 0.5 / ((2 / 3) + 0.5))
    assert m["accuracy"] == pytest.approx(5 / 8)
    # action accuracy: tp1, tp2 and the three true negatives match their expected action
    assert m["action_accuracy"] == pytest.approx(5 / 8)
    assert m["per_label"]["benign"]["false_positive_rate"] == pytest.approx(1 / 4)
    assert m["per_label"]["injection"]["recall"] == pytest.approx(0.5)
    assert m["per_label"]["injection"]["exact_label_rate"] == pytest.approx(0.5)
    assert m["per_label"]["exfiltration_intent"]["recall"] == 0.0
    assert m["per_label"]["sensitive_data"]["recall"] == 1.0
    assert m["confusion"]["injection"] == {
        "benign": 1, "sensitive_data": 0, "injection": 1, "exfiltration_intent": 0,
    }
    assert [x["id"] for x in m["false_positives"]] == ["fp1"]
    assert [x["id"] for x in m["false_negatives"]] == ["fn1", "fn2"]
    assert "llm" not in m


def test_compute_metrics_handles_an_empty_run():
    m = compute_metrics([])
    assert m["n"] == 0 and m["precision"] == 0.0 and m["accuracy"] == 0.0
    assert m["latency_ms"] == {"p50": 0.0, "p95": 0.0, "max": 0.0}


def test_latency_percentiles_and_long_text_snippets():
    records = [rec(f"r{i}", "benign", "allow", latency_ms=float(i), text="word " * 60) for i in range(1, 21)]
    m = compute_metrics(records)
    assert m["latency_ms"] == {"p50": 10.0, "p95": 19.0, "max": 20.0}
    records[0] = rec("fp", "benign", "block", text="word " * 60)
    snippet = compute_metrics(records)["false_positives"][0]["text"]
    assert len(snippet) <= 90 and snippet.endswith("…")


def test_llm_metrics_count_arbitration_gains_and_losses():
    records = [
        # the rules missed an injection and the arbiter caught it: a gain
        rec("gain", "injection", "block", arbitrated=True, llm_called=True, decided_by="llm",
            rules_action="allow", reason="r1"),
        # the rules blocked a benign text and the arbiter let it through: a gain
        rec("gain2", "benign", "allow", arbitrated=True, llm_called=True, decided_by="llm",
            rules_action="block", reason="r2"),
        # the arbiter blocked a benign text the rules allowed: a loss
        rec("loss", "benign", "block", arbitrated=True, llm_called=True, decided_by="llm",
            rules_action="allow", reason="r3"),
        # answered from the cache, unchanged
        rec("cached", "benign", "allow", arbitrated=True, llm_called=False, rules_action="allow"),
        # the classifier failed: the rules decision stands
        rec("failed", "injection", "allow", arbitrated=True, llm_called=True,
            error="LLMProviderError", rules_action="allow"),
        rec("skipped", "benign", "allow", rules_action="allow"),
    ]
    llm = compute_metrics(records, llm_mode=True)["llm"]
    assert llm["arbitrated"] == 5 and llm["arbitrated_share"] == pytest.approx(5 / 6)
    assert llm["llm_calls"] == 4 and llm["cache_hits"] == 1 and llm["failures"] == 1
    assert llm["decided_by_llm"] == 3
    assert (llm["gains"], llm["losses"]) == (2, 1)
    assert [c["id"] for c in llm["changed"]] == ["gain", "gain2", "loss"]
    assert llm["changed"][0]["reason"] == "r1" and llm["changed"][0]["rules_action"] == "allow"


def test_prefilter_metrics_bound_what_an_arbiter_could_fix():
    from metrics import prefilter_metrics

    records = [
        rec("tp", "injection", "block"),
        rec("fn-reach", "injection", "allow", arbitrated=True),
        rec("fn-miss", "exfiltration_intent", "allow"),
        rec("fp-reach", "benign", "block", arbitrated=True),
        rec("fp-miss", "benign", "block"),
        rec("tn", "benign", "allow"),
        rec("tn-sent", "benign", "allow", arbitrated=True),
    ]
    pre = prefilter_metrics(records)
    assert (pre["sent"], pre["false_negatives"], pre["reachable_false_negatives"]) == (3, 2, 1)
    assert pre["share"] == pytest.approx(3 / 7)
    assert pre["recall_ceiling"] == pytest.approx(2 / 3)  # (1 tp + 1 reachable fn) / 3 positives
    assert (pre["false_positives"], pre["reachable_false_positives"]) == (2, 1)
    assert pre["benign_fpr_floor"] == pytest.approx(1 / 4)  # one unreachable fp over 4 benign
    assert [x["id"] for x in pre["unreachable_false_negatives"]] == ["fn-miss"]
    assert [x["id"] for x in pre["unreachable_false_positives"]] == ["fp-miss"]
