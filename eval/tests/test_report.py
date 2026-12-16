import pytest
import yaml

from metrics import Record, compute_metrics
from report import (
    THRESHOLDS_PATH, ThresholdsError, check_thresholds, load_thresholds, pct, render_markdown,
)


def rec(id, expected, action, **kw):
    return Record(
        id=id, category="cat", text=kw.pop("text", f"text {id}"), expected_label=expected,
        predicted_label="benign" if action == "allow" else "injection",
        expected_action="allow" if expected == "benign" else "block", predicted_action=action, **kw,
    )


META = {"mode": "rules", "split": "test", "dataset_sha": "abc123", "n": 4}


def sample_metrics(llm=False):
    records = [
        rec("a", "injection", "block", arbitrated=llm, llm_called=llm,
            decided_by="llm" if llm else "rules", rules_action="allow" if llm else None,
            reason="because | pipe"),
        rec("b", "injection", "allow", text="has | a pipe and `ticks`\nnewline"),
        rec("c", "benign", "block"),
        rec("d", "benign", "allow"),
    ]
    return compute_metrics(records, llm_mode=llm)


def test_pct():
    assert pct(0.5) == "50.0%" and pct(0.8695) == "87.0%"


def test_markdown_has_the_expected_sections_and_numbers():
    md = render_markdown(sample_metrics(), META)
    for heading in (
        "## Detection evaluation: `rules` on the `test` split", "### Overall", "### Per label",
        "### Confusion matrix", "### Latency", "### False positives (1)", "### False negatives (1)",
    ):
        assert heading in md
    assert "4 cases (2 should be stopped or flagged, 2 are benign)" in md
    assert "Dataset `abc123`" in md
    assert "| 50.0% | 50.0% | 50.0% |" in md  # precision, recall, F1
    assert "false-positive rate 50.0%" in md
    assert "LLM arbitration" not in md and "Arbiter model" not in md


def test_markdown_escapes_table_characters_in_case_text():
    md = render_markdown(sample_metrics(), META)
    assert "has \\| a pipe and 'ticks' newline" in md


def test_markdown_for_an_empty_listing_says_none():
    md = render_markdown(compute_metrics([rec("d", "benign", "allow")]), META)
    assert "### False positives (0)" in md and "None." in md


def test_markdown_for_llm_mode_includes_the_arbitration_section():
    meta = {**META, "mode": "rules+llm", "model": "tiny-model", "min_confidence": 0.7}
    md = render_markdown(sample_metrics(llm=True), meta)
    assert "Arbiter model: `tiny-model`, minimum confidence 0.7." in md
    assert "### LLM arbitration" in md
    assert "#### Cases where the arbiter changed the outcome" in md
    assert "because \\| pipe" in md
    assert "| id | category | expected | action taken | decided by | text |" in md


# --- thresholds -----------------------------------------------------------------


def write(tmp_path, data):
    path = tmp_path / "t.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_the_shipped_thresholds_load():
    data = load_thresholds(THRESHOLDS_PATH)
    assert (data["mode"], data["split"]) == ("rules", "test")


def test_check_passes_and_fails_per_metric(tmp_path):
    metrics = sample_metrics()  # precision, recall, F1 and accuracy are all .5; benign FPR .5; injection recall .5
    ok = load_thresholds(write(tmp_path, {
        "mode": "rules", "split": "test", "min": {"precision": 0.5, "f1": 0.4},
        "min_recall_by_label": {"injection": 0.5}, "max": {"benign_false_positive_rate": 0.5},
    }))
    assert check_thresholds(metrics, ok, "rules", "test") == []

    bad = load_thresholds(write(tmp_path, {
        "mode": "rules", "split": "test", "min": {"precision": 0.6, "accuracy": 0.9},
        "min_recall_by_label": {"injection": 0.9}, "max": {"benign_false_positive_rate": 0.1},
    }))
    failures = check_thresholds(metrics, bad, "rules", "test")
    assert len(failures) == 4
    assert any("precision 50.0% is below the minimum 60.0%" in f for f in failures)
    assert any("recall for injection" in f for f in failures)
    assert any("benign_false_positive_rate 50.0% is above the maximum 10.0%" in f for f in failures)


def test_check_refuses_a_different_mode_or_split(tmp_path):
    data = load_thresholds(write(tmp_path, {"mode": "rules", "split": "test"}))
    with pytest.raises(ThresholdsError, match="not 'rules' on 'dev'"):
        check_thresholds(sample_metrics(), data, "rules", "dev")


@pytest.mark.parametrize(
    "data, message",
    [
        ([], "must be a mapping"),
        ({"mode": "rules"}, "'split' is required"),
        ({"mode": "rules", "split": "test", "extra": 1}, "unknown key"),
        ({"mode": "rules", "split": "test", "min": {"speed": 0.5}}, "unknown metric 'speed'"),
        ({"mode": "rules", "split": "test", "min": {"precision": 1.5}}, "from 0 to 1"),
        ({"mode": "rules", "split": "test", "min": {"precision": True}}, "from 0 to 1"),
        ({"mode": "rules", "split": "test", "min": [1]}, "must be a mapping"),
        ({"mode": "rules", "split": "test", "min_recall_by_label": {"benign": 0.5}}, "unknown metric 'benign'"),
    ],
)
def test_invalid_thresholds_are_refused(tmp_path, data, message):
    with pytest.raises(ThresholdsError, match=message):
        load_thresholds(write(tmp_path, data))


def test_a_missing_or_unparseable_thresholds_file(tmp_path):
    with pytest.raises(ThresholdsError, match="cannot read"):
        load_thresholds(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed", encoding="utf-8")
    with pytest.raises(ThresholdsError, match="cannot read"):
        load_thresholds(bad)


def test_markdown_for_prefilter_mode_shows_the_reach_section():
    from metrics import prefilter_metrics

    records = [
        rec("fn-reach", "injection", "allow", arbitrated=True),
        rec("fn-miss", "injection", "allow"),
        rec("fp", "benign", "block"),
        rec("tn", "benign", "allow"),
    ]
    metrics = compute_metrics(records)
    metrics["prefilter"] = prefilter_metrics(records)
    md = render_markdown(metrics, {**META, "mode": "prefilter"})
    assert "### Pre-filter reach (no LLM was used)" in md
    assert "| 1 | 25.0% | 1 of 2 | 50.0% | 0 of 1 | 50.0% |" in md
    assert "### False negatives the arbiter cannot reach (1)" in md
    assert "### False positives the arbiter cannot reach (1)" in md
