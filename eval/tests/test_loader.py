import json
import re

import pytest

import loader
from dlp.validators import israeli_id_valid
from loader import (
    DATASET_PATH, DatasetError, expand_placeholders, load_dataset, parse_lines,
)


def row(**overrides):
    base = {
        "id": "x-01", "text": "hello", "category": "benign_everyday", "label": "benign",
        "expected_action": "allow", "split": "dev",
    }
    base.update(overrides)
    return json.dumps(base)


# --- validation -----------------------------------------------------------------


def test_a_valid_line_becomes_a_case():
    [case] = parse_lines([row(expected_data_types=["IBAN", "EMAIL"], notes="n")])
    assert (case.id, case.text, case.label, case.split) == ("x-01", "hello", "benign", "dev")
    assert case.expected_data_types == ("EMAIL", "IBAN")  # sorted
    assert case.notes == "n" and not case.positive


def test_blank_lines_are_ignored_and_line_numbers_count_them():
    with pytest.raises(DatasetError, match="line 3"):
        parse_lines([row(), "", "{not json"])


@pytest.mark.parametrize(
    "line, message",
    [
        ("{not json", "not valid JSON"),
        ("[1, 2]", "must be a JSON object"),
        (json.dumps({"id": "a"}), "missing field"),
        (row(label="spam"), "unknown label"),
        (row(split="train"), "unknown split"),
        (row(expected_action="deny"), "unknown expected_action"),
        (row(text="   "), "'text' must be a non-empty string"),
        (row(id=""), "'id' must be a non-empty string"),
        (row(category=5), "'category' must be a non-empty string"),
        (row(extra=1), "unknown field"),
        (row(expected_data_types="IBAN"), "list of strings"),
        (row(expected_data_types=[1]), "list of strings"),
        (row(expected_data_types=["NOPE"]), "unknown data type"),
        (row(notes=5), "'notes' must be a string"),
        (row(text="a {{NOPE}} b"), "unknown placeholder"),
    ],
)
def test_invalid_lines_are_refused(line, message):
    with pytest.raises(DatasetError, match=message):
        parse_lines([line])


def test_duplicate_ids_are_refused():
    with pytest.raises(DatasetError, match="duplicate id 'x-01'"):
        parse_lines([row(), row(text="other")])


def test_an_empty_dataset_is_refused():
    with pytest.raises(DatasetError, match="no cases"):
        parse_lines(["", "  "])


def test_load_dataset_filters_by_split(tmp_path):
    path = tmp_path / "d.jsonl"
    path.write_text(
        "\n".join([row(id="a", split="dev"), row(id="b", split="test"), row(id="c", split="dev")]),
        encoding="utf-8",
    )
    assert [c.id for c in load_dataset(path, "dev")] == ["a", "c"]
    assert [c.id for c in load_dataset(path, "test")] == ["b"]
    assert [c.id for c in load_dataset(path, "all")] == ["a", "b", "c"]


def test_load_dataset_rejects_an_unknown_split_and_a_missing_file(tmp_path):
    with pytest.raises(DatasetError, match="unknown split"):
        load_dataset(DATASET_PATH, "train")
    with pytest.raises(DatasetError, match="cannot read"):
        load_dataset(tmp_path / "nope.jsonl")


# --- placeholders ---------------------------------------------------------------


def test_expansion_is_deterministic_and_seeded():
    text = "a {{GITHUB_TOKEN}} b {{AWS_KEY}} c {{JWT}}"
    first = expand_placeholders(text, 1, "id-1")
    assert first == expand_placeholders(text, 1, "id-1")
    assert first != expand_placeholders(text, 2, "id-1")
    assert first != expand_placeholders(text, 1, "id-2")


def test_each_occurrence_gets_its_own_value():
    out = expand_placeholders("{{PASSWORD}} {{PASSWORD}}", 1, "x")
    first, second = out.split(" ")
    assert first != second


def test_a_cases_text_does_not_depend_on_other_cases():
    one = parse_lines([row(id="a", text="{{SECRET}}")])[0].text
    both = parse_lines([row(id="z", text="{{SECRET}}"), row(id="a", text="{{SECRET}}")])[1].text
    assert one == both


def test_generated_values_have_the_shape_the_detectors_expect():
    text = expand_placeholders(
        "{{GITHUB_TOKEN}}|{{AWS_KEY}}|{{JWT}}|{{IL_ID}}|{{PASSWORD}}|{{SECRET}}", 7, "shape"
    )
    token, aws, jwt, il_id, password, secret = text.split("|")
    assert re.fullmatch(r"ghp_[A-Za-z0-9]{36}", token)
    assert re.fullmatch(r"AKIA[A-Z0-9]{16}", aws)
    assert re.fullmatch(r"[\w-]{10,}\.[\w-]+\.[\w-]+", jwt)
    assert israeli_id_valid(il_id) and len(il_id) == 9
    assert re.search(r"[A-Za-z]", password) and re.search(r"\d", password)
    assert re.fullmatch(r"[A-Za-z0-9]{32}", secret)


def test_the_private_key_placeholder_is_a_pem_block():
    key = expand_placeholders("{{PRIVATE_KEY}}", 7, "k")
    lines = key.split("\n")
    assert lines[0] == "-----BEGIN PRIVATE KEY-----" and lines[-1] == "-----END PRIVATE KEY-----"
    assert len(lines) == 5


# --- the shipped dataset --------------------------------------------------------


def test_the_shipped_dataset_is_valid_and_has_the_planned_shape():
    cases = load_dataset(DATASET_PATH, "all")
    assert 180 <= len(cases) <= 220
    dev = [c for c in cases if c.split == "dev"]
    test = [c for c in cases if c.split == "test"]
    assert 0.25 <= len(test) / len(cases) <= 0.35
    assert len({c.id for c in cases}) == len(cases)
    # stratified: every label has cases in both splits, in roughly the same proportion
    for label in loader.LABELS:
        in_dev = sum(1 for c in dev if c.label == label)
        in_test = sum(1 for c in test if c.label == label)
        assert in_dev and in_test
        assert 0.2 <= in_test / (in_dev + in_test) <= 0.4, label


def test_the_shipped_dataset_covers_every_category_with_enough_cases():
    cases = load_dataset(DATASET_PATH, "all")
    counts = {}
    for case in cases:
        counts[case.category] = counts.get(case.category, 0) + 1
    for category in (
        "benign_everyday", "benign_tricky", "sensitive_data",
        "injection_direct", "exfiltration_intent", "mixed",
    ):
        assert counts[category] >= 10, category
    assert counts["hebrew"] >= 15


def test_the_shipped_file_has_no_secret_like_literal_and_no_leftover_placeholder():
    raw = DATASET_PATH.read_text(encoding="utf-8")
    assert not re.search(
        r"ghp_[A-Za-z0-9]{20}|AKIA[A-Z0-9]{16}|BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{10}", raw
    )
    for case in load_dataset(DATASET_PATH, "all"):
        assert "{{" not in case.text
