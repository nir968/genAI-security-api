#!/usr/bin/env python3
"""Evaluate the gateway's detection against the labeled dataset.

    python eval/run_eval.py --mode rules --split test --check
    python eval/run_eval.py --mode rules --split dev

It calls the same decision code as POST /inspect (gateway/detection.py), in
process: no HTTP, no database. Reports are written to eval/reports/.
"""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Callable, List, Optional, Sequence

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
for path in (EVAL_DIR, REPO_ROOT / "gateway"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))  # pragma: no cover (already set by pytest)

from detection import analyze_prompt  # noqa: E402  (needs gateway/ on sys.path)

from loader import DATASET_PATH, DEFAULT_SEED, Case, DatasetError, load_dataset  # noqa: E402
from metrics import Record, compute_metrics, predicted_label  # noqa: E402
from report import ThresholdsError, check_thresholds, load_thresholds, render_markdown  # noqa: E402

REPORTS_DIR = EVAL_DIR / "reports"
MODES = ("rules",)


def dataset_digest(path: Path = DATASET_PATH) -> str:
    """Short SHA-256 of the dataset file, so a report says which data it used."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]


def evaluate_case(case: Case, decide: Callable) -> Record:
    """Run one case through the decision function and time it."""
    started = time.perf_counter()
    result = decide(case.text)
    latency_ms = (time.perf_counter() - started) * 1000
    dlp = result.dlp
    return Record(
        id=case.id,
        category=case.category,
        text=case.text,
        expected_label=case.label,
        predicted_label=predicted_label(result.threat_type, result.action),
        expected_action=case.expected_action,
        predicted_action=result.action,
        expected_types=case.expected_data_types,
        predicted_types=tuple(dlp.data_types) if dlp is not None else (),
        threat_type=result.threat_type,
        latency_ms=latency_ms,
    )


def run_cases(cases: Sequence[Case], decide: Callable) -> List[Record]:
    return [evaluate_case(case, decide) for case in cases]


def write_reports(out_dir: Path, mode: str, split: str, metrics: dict, meta: dict) -> List[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    markdown = out_dir / f"{mode}-{split}.md"
    data = out_dir / f"{mode}-{split}.json"
    markdown.write_text(render_markdown(metrics, meta), encoding="utf-8", newline="\n")
    data.write_text(
        json.dumps({"meta": meta, "metrics": metrics}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return [markdown, data]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate the gateway's detection on the labeled dataset.")
    parser.add_argument("--mode", choices=MODES, default="rules")
    parser.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed for the placeholder values")
    parser.add_argument("--out-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument(
        "--check", action="store_true",
        help="exit 1 if a metric is below eval/thresholds.yaml (rules mode, test split)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cases = load_dataset(args.dataset, args.split, args.seed)
    except DatasetError as exc:
        print(f"dataset error: {exc}", file=sys.stderr)
        return 2
    if not cases:
        print(f"dataset error: no cases in the '{args.split}' split", file=sys.stderr)
        return 2

    records = run_cases(cases, analyze_prompt)
    metrics = compute_metrics(records)
    meta = {"mode": args.mode, "split": args.split, "dataset_sha": dataset_digest(args.dataset), "n": len(records)}
    paths = write_reports(args.out_dir, args.mode, args.split, metrics, meta)

    print(f"{args.mode} / {args.split}: {len(records)} cases")
    print(
        f"  precision {metrics['precision']:.3f}  recall {metrics['recall']:.3f}  "
        f"F1 {metrics['f1']:.3f}  accuracy {metrics['accuracy']:.3f}  "
        f"benign FPR {metrics['per_label']['benign']['false_positive_rate']:.3f}"
    )
    print("  wrote " + ", ".join(str(path) for path in paths))

    if args.check:
        try:
            failures = check_thresholds(metrics, load_thresholds(), args.mode, args.split)
        except ThresholdsError as exc:
            print(f"threshold error: {exc}", file=sys.stderr)
            return 2
        if failures:
            print("REGRESSION: " + "; ".join(failures), file=sys.stderr)
            return 1
        print("  thresholds: pass")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
