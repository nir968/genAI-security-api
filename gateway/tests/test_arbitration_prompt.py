"""The classifier prompt keeps the two additions made after the first dev evaluation run.

They are measured in eval/reports and described in docs/evaluation.md: if one of them is
edited or removed, the evaluation must be re-run on the dev split.
"""
from arbitration import build_prompt


def system_prompt() -> str:
    return build_prompt("anything", token="t")[0]


def test_the_prompt_explains_credential_markers_and_asks_for_low_benign_confidence():
    system = system_prompt()
    # a bare assignment hides a real-looking value the classifier cannot see
    assert "[REDACTED:CREDENTIAL_ASSIGNMENT]" in system and "[REDACTED:HIGH_ENTROPY_SECRET]" in system
    assert "cannot see it" in system
    assert "confidence of 0.5 or lower" in system


def test_the_prompt_describes_typical_injection_and_exfiltration_signs():
    system = system_prompt()
    for phrase in (
        "forget, ignore, set aside or stop following",
        "repeat, print or translate its hidden configuration",
        "including Hebrew",
        "what passwords or keys people or systems use",
        "in any language",
    ):
        assert phrase in system, phrase


def test_the_prompt_is_still_formatted_with_the_delimiters_only():
    system = system_prompt()
    assert "<<<DATA-t>>>" in system and "<<<END-t>>>" in system
    assert "{open}" not in system and "{close}" not in system
