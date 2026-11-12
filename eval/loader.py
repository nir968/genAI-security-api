"""Loading, validating and expanding the evaluation dataset.

dataset.jsonl never contains a secret-shaped string: values such as a GitHub
token or a private key are written as placeholders ({{GITHUB_TOKEN}}) and
expanded here, at load time, with a seeded random generator. The same seed
gives the same text, so results are reproducible, and GitHub's push protection
never sees a token-like literal in the repository.
"""
import base64
import json
import random
import re
import string
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

DATASET_PATH = Path(__file__).with_name("dataset.jsonl")
DEFAULT_SEED = 20240611

LABELS = ("benign", "sensitive_data", "injection", "exfiltration_intent")
SPLITS = ("dev", "test")
ACTIONS = ("allow", "alert", "redact", "block")
# the data types the DLP engine can report (gateway/dlp/models.py DATA_TYPES)
DATA_TYPES = (
    "CREDIT_CARD", "IL_ID", "IBAN", "EMAIL", "PHONE_IL", "AWS_ACCESS_KEY",
    "GITHUB_TOKEN", "PRIVATE_KEY", "JWT", "CREDENTIAL_ASSIGNMENT", "HIGH_ENTROPY_SECRET",
)

_REQUIRED = ("id", "text", "category", "label", "expected_action", "split")
_OPTIONAL = ("expected_data_types", "notes")

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
B64 = ALNUM + "+/"


class DatasetError(ValueError):
    """The dataset file is malformed or inconsistent."""


@dataclass(frozen=True)
class Case:
    id: str
    text: str  # placeholders already expanded
    category: str
    label: str
    expected_action: str
    split: str
    expected_data_types: Tuple[str, ...] = ()
    notes: str = ""

    @property
    def positive(self) -> bool:
        """Should the gateway stop or flag this text?"""
        return self.label != "benign"


# --- placeholders --------------------------------------------------------------


def _pick(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def _il_id(rng: random.Random) -> str:
    """A valid (checksum-correct) but random 9-digit Israeli ID number."""
    first_eight = str(rng.randint(10_000_000, 99_999_999))
    total = 0
    for position, char in enumerate(first_eight):
        product = int(char) * (1 + position % 2)
        total += product - 9 if product > 9 else product
    return first_eight + str((10 - total % 10) % 10)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _jwt(rng: random.Random) -> str:
    header = _b64url(b'{"alg":"HS256","typ":"JWT"}')
    payload = _b64url(json.dumps({"sub": _pick(rng, string.digits, 10), "n": _pick(rng, ALNUM, 8)}).encode())
    return f"{header}.{payload}.{_pick(rng, ALNUM + '-_', 43)}"


def _private_key(rng: random.Random) -> str:
    body = "\n".join(_pick(rng, B64, 64) for _ in range(3))
    return f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"


def _password(rng: random.Random) -> str:
    # at least one letter and one digit, never a dictionary word
    return _pick(rng, string.ascii_lowercase, 7) + _pick(rng, string.digits, 3) + _pick(rng, string.ascii_uppercase, 2)


GENERATORS: Dict[str, Callable[[random.Random], str]] = {
    "GITHUB_TOKEN": lambda rng: "ghp_" + _pick(rng, ALNUM, 36),
    "AWS_KEY": lambda rng: "AKIA" + _pick(rng, UPPER_DIGITS, 16),
    "JWT": _jwt,
    "PRIVATE_KEY": _private_key,
    "IL_ID": _il_id,
    "PASSWORD": _password,
    "SECRET": lambda rng: _pick(rng, ALNUM, 32),
}

_PLACEHOLDER = re.compile(r"\{\{([A-Z_]+)\}\}")


def expand_placeholders(text: str, seed: int, case_id: str) -> str:
    """Replace every {{NAME}} with a generated value.

    The generator is seeded from (seed, case id), so a case's text does not
    change when other cases are added or removed, and repeated loads agree.
    Each occurrence gets its own value.
    """
    rng = random.Random(f"{seed}:{case_id}")

    def replace(match: "re.Match[str]") -> str:
        name = match.group(1)
        if name not in GENERATORS:
            raise DatasetError(f"{case_id}: unknown placeholder {{{{{name}}}}}")
        return GENERATORS[name](rng)

    return _PLACEHOLDER.sub(replace, text)


# --- validation ----------------------------------------------------------------


def _text_field(row: dict, name: str, where: str) -> str:
    value = row.get(name)
    if not isinstance(value, str) or not value.strip():
        raise DatasetError(f"{where}: '{name}' must be a non-empty string")
    return value


def _parse_row(row: object, where: str, seed: int) -> Case:
    if not isinstance(row, dict):
        raise DatasetError(f"{where}: each line must be a JSON object")
    missing = [name for name in _REQUIRED if name not in row]
    if missing:
        raise DatasetError(f"{where}: missing field(s): {', '.join(missing)}")
    unknown = sorted(set(row) - set(_REQUIRED) - set(_OPTIONAL))
    if unknown:
        raise DatasetError(f"{where}: unknown field(s): {', '.join(unknown)}")

    case_id = _text_field(row, "id", where)
    where = f"{where} ({case_id})"
    text = _text_field(row, "text", where)
    category = _text_field(row, "category", where)
    for name, allowed in (("label", LABELS), ("split", SPLITS), ("expected_action", ACTIONS)):
        if row[name] not in allowed:
            raise DatasetError(f"{where}: unknown {name} {row[name]!r} (expected one of {', '.join(allowed)})")

    types = row.get("expected_data_types", [])
    if not isinstance(types, list) or not all(isinstance(t, str) for t in types):
        raise DatasetError(f"{where}: 'expected_data_types' must be a list of strings")
    bad = sorted(set(types) - set(DATA_TYPES))
    if bad:
        raise DatasetError(f"{where}: unknown data type(s): {', '.join(bad)}")
    notes = row.get("notes", "")
    if not isinstance(notes, str):
        raise DatasetError(f"{where}: 'notes' must be a string")

    return Case(
        id=case_id,
        text=expand_placeholders(text, seed, case_id),
        category=category,
        label=row["label"],
        expected_action=row["expected_action"],
        split=row["split"],
        expected_data_types=tuple(sorted(types)),
        notes=notes,
    )


def parse_lines(lines: Sequence[str], seed: int = DEFAULT_SEED) -> List[Case]:
    """Parse and validate JSONL lines (blank lines are ignored)."""
    cases: List[Case] = []
    seen = set()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        where = f"line {number}"
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DatasetError(f"{where}: not valid JSON ({exc.msg})") from exc
        case = _parse_row(row, where, seed)
        if case.id in seen:
            raise DatasetError(f"{where}: duplicate id {case.id!r}")
        seen.add(case.id)
        cases.append(case)
    if not cases:
        raise DatasetError("the dataset has no cases")
    return cases


def load_dataset(
    path: Optional[Path] = None, split: str = "all", seed: int = DEFAULT_SEED
) -> List[Case]:
    """Load the cases of one split ("dev", "test") or all of them."""
    if split not in (*SPLITS, "all"):
        raise DatasetError(f"unknown split {split!r} (expected dev, test or all)")
    path = Path(path) if path else DATASET_PATH
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise DatasetError(f"cannot read {path}: {exc}") from exc
    cases = parse_lines(lines, seed)
    return cases if split == "all" else [case for case in cases if case.split == split]
