#!/usr/bin/env python3
"""Evaluate the gateway's detection against the labeled dataset.

    python eval/run_eval.py --mode rules --split test --check
    python eval/run_eval.py --mode rules --split dev
    python eval/run_eval.py --mode prefilter --split dev        # no LLM needed
    python eval/run_eval.py --mode rules+llm --split dev \\
        --base-url http://localhost:11434/v1 --model llama3.2:3b --timeout 60

It calls the same decision code as POST /inspect (gateway/arbitration.py
decide), in process: no HTTP, no database. Reports are written to eval/reports/.

Modes:
  rules      the keyword and DLP rules only (what the gateway does by default)
  rules+llm  the rules, then the LLM arbiter for gray-zone cases
  prefilter  the rules, plus which cases the arbiter's pre-filter would send to
             an LLM. Needs no LLM: it bounds how much an arbiter could help.
"""
import argparse
import hashlib
import json
import os
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
for path in (EVAL_DIR, REPO_ROOT / "gateway"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))  # pragma: no cover (already set by pytest)

from arbitration import (  # noqa: E402  (needs gateway/ on sys.path)
    Arbiter, ArbitrationConfig, DEFAULT_MIN_CONFIDENCE, needs_arbitration,
)
from detection import analyze_prompt  # noqa: E402
from llm import OpenAICompatibleProvider  # noqa: E402

from loader import DATASET_PATH, DEFAULT_SEED, Case, DatasetError, load_dataset  # noqa: E402
from metrics import Record, compute_metrics, predicted_label, prefilter_metrics  # noqa: E402
from report import ThresholdsError, check_thresholds, load_thresholds, render_markdown  # noqa: E402

REPORTS_DIR = EVAL_DIR / "reports"
MODES = ("rules", "rules+llm", "prefilter")

# A decider returns (final decision, the rules' own decision or None).
Decider = Callable[[str], Tuple[object, Optional[object]]]


def dataset_digest(path: Path = DATASET_PATH) -> str:
    """Short SHA-256 of the dataset file, so a report says which data it used."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]


def rules_decider(text: str):
    return analyze_prompt(text), None


def prefilter_decider(text: str):
    """The rules' decision, with `arbitrated` set when the pre-filter would ask an LLM."""
    result = analyze_prompt(text)
    return replace(result, arbitrated=needs_arbitration(text, result)), result


def llm_decider(arbiter: Arbiter) -> Decider:
    def decide(text: str):
        rules = analyze_prompt(text)
        return arbiter.review(text, rules), rules

    return decide


def evaluate_case(case: Case, decide: Decider) -> Record:
    """Run one case through the decision function and time it."""
    started = time.perf_counter()
    result, rules = decide(case.text)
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
        arbitrated=result.arbitrated,
        llm_called=result.llm_called,
        decided_by=result.decided_by,
        reason=result.arbitration_reason,
        error=result.arbitration_error,
        rules_label=predicted_label(rules.threat_type, rules.action) if rules is not None else None,
        rules_action=rules.action if rules is not None else None,
    )


def run_cases(cases: Sequence[Case], decide: Decider) -> List[Record]:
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
    parser = argparse.ArgumentParser(
        description="Evaluate the gateway's detection on the labeled dataset.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--mode", choices=MODES, default="rules")
    parser.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed for the placeholder values")
    parser.add_argument("--out-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument(
        "--check", action="store_true",
        help="exit 1 if a metric is below eval/thresholds.yaml (rules mode, test split)",
    )
    llm = parser.add_argument_group("rules+llm mode")
    llm.add_argument("--base-url", default=os.environ.get("LLM_BASE_URL") or "http://localhost:11434/v1",
                     help="OpenAI-compatible server (default: a local Ollama)")
    llm.add_argument("--model", default=os.environ.get("LLM_MODEL"), help="model name, e.g. llama3.2:3b")
    llm.add_argument("--api-key", default=os.environ.get("LLM_API_KEY"))
    llm.add_argument("--min-confidence", type=float, default=DEFAULT_MIN_CONFIDENCE)
    llm.add_argument("--timeout", type=float, default=60.0,
                     help="seconds per LLM call (local CPU models are slow; the gateway default is 5)")
    return parser


def build_arbiter(args: argparse.Namespace) -> Arbiter:
    provider = OpenAICompatibleProvider(args.base_url, args.model, api_key=args.api_key)
    return Arbiter(provider, ArbitrationConfig(True, args.min_confidence, args.timeout, 1024))


def main(argv: Optional[Sequence[str]] = None, arbiter: Optional[Arbiter] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cases = load_dataset(args.dataset, args.split, args.seed)
    except DatasetError as exc:
        print(f"dataset error: {exc}", file=sys.stderr)
        return 2
    if not cases:
        print(f"dataset error: no cases in the '{args.split}' split", file=sys.stderr)
        return 2

    meta = {"mode": args.mode, "split": args.split, "dataset_sha": dataset_digest(args.dataset), "n": len(cases)}
    if args.mode == "rules":
        decider: Decider = rules_decider
    elif args.mode == "prefilter":
        decider = prefilter_decider
    else:
        if arbiter is None:
            if not args.model:
                print("rules+llm needs --model (or LLM_MODEL), for example --model llama3.2:3b", file=sys.stderr)
                return 2
            arbiter = build_arbiter(args)
        decider = llm_decider(arbiter)
        meta.update(model=args.model or "custom", min_confidence=arbiter.config.min_confidence)

    records = run_cases(cases, decider)
    metrics = compute_metrics(records, llm_mode=args.mode == "rules+llm")
    if args.mode == "prefilter":
        metrics["prefilter"] = prefilter_metrics(records)

    llm = metrics.get("llm")
    if llm and llm["llm_calls"] and llm["failures"] == llm["llm_calls"]:
        print(
            f"every one of the {llm['llm_calls']} LLM calls failed (is the server at {args.base_url} running "
            f"and is the model pulled? try a larger --timeout). No report was written.",
            file=sys.stderr,
        )
        return 3

    paths = write_reports(args.out_dir, args.mode, args.split, metrics, meta)

    print(f"{args.mode} / {args.split}: {len(records)} cases")
    print(
        f"  precision {metrics['precision']:.3f}  recall {metrics['recall']:.3f}  "
        f"F1 {metrics['f1']:.3f}  accuracy {metrics['accuracy']:.3f}  "
        f"benign FPR {metrics['per_label']['benign']['false_positive_rate']:.3f}"
    )
    if llm:
        print(
            f"  arbitrated {llm['arbitrated']} ({llm['arbitrated_share']:.1%}), LLM calls {llm['llm_calls']}, "
            f"failures {llm['failures']}, gains {llm['gains']}, losses {llm['losses']}"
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
