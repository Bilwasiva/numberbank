"""Frictionless CLI for NumberBank (`numberbank` / `nb`).

Commands:
  numberbank init          Scaffold ledger.json, Overleaf macros, and GitHub Action workflow
  numberbank record        Record a provenance-checked scalar measurement into a ledger
  numberbank compile       Pass 1: expand \\nb{k} macros and emit Source-Map Manifest M_D
  numberbank export-macros Generate pure-LaTeX numberbank_macros.tex for Overleaf
  numberbank check         Pass 2: gate a LaTeX manuscript (text / json / github / sarif)
  numberbank verify-ledger Verify SHA-256 cryptographic integrity of a ledger (Boundary I)
  numberbank demo          Run the 60-second live anti-fabrication & rounding-drift demo
  numberbank benchmark     Run the 13-fault + 7-benign adversarial mutation benchmark suite
  numberbank version       Print package version and citation metadata
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from numberbank.benchmark import BenchmarkHarness
from numberbank.compiler import CompilationError, NumberBankCompiler
from numberbank.demo import run_demo
from numberbank.gate import NumberBankGate
from numberbank.ledger import (
    DType,
    Ledger,
    LedgerIntegrityError,
    Provenance,
    ProvenanceViolationError,
)


def _parse_cli_value(raw: str, dtype: DType):
    if dtype == DType.BOOL:
        low = raw.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
        raise ValueError(f"Cannot parse boolean value {raw!r}.")
    if dtype == DType.INT:
        return int(raw)
    if dtype in (DType.FLOAT, DType.PCT):
        return float(raw)
    return raw


def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    root.mkdir(parents=True, exist_ok=True)

    ledger_path = root / "ledger.json"
    if not ledger_path.exists() or args.force:
        ledger = Ledger(name=f"{root.name}_ledger")
        ledger.record(
            "metrics/accuracy",
            0.8084,
            Provenance.REAL_DATA,
            dtype=DType.FLOAT,
            ci_half_width=0.0042,
            description="Example primary metric recorded by experiment script",
        )
        ledger.record(
            "dataset/n_examples",
            10000,
            Provenance.REAL_DATA,
            dtype=DType.INT,
            description="Example dataset evaluation split size",
        )
        ledger.save(ledger_path)
    else:
        ledger = Ledger.load(ledger_path)

    compiler = NumberBankCompiler()
    macros_path = root / "numberbank_macros.tex"
    compiler.export_overleaf_macros(ledger, macros_path)

    wf_dir = root / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf_path = wf_dir / "numberbank.yml"
    if not wf_path.exists() or args.force:
        wf_path.write_text(
            """name: NumberBank Integrity Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  verify-paper:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Bilwasiva/numberbank@v1
        with:
          manuscript: paper.tex
          ledger: ledger.json
          generate-badge: "true"
""",
            encoding="utf-8",
        )

    print(f"Initialized NumberBank project in {root}:")
    print(f"  - Ledger:          {ledger_path}")
    print(f"  - Overleaf macros: {macros_path}")
    print(f"  - GitHub Action:   {wf_path}")
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger)
    if ledger_path.exists():
        ledger = Ledger.load(ledger_path, verify=True, strict_write_once=not args.overwrite)
    else:
        ledger = Ledger(strict_write_once=not args.overwrite)

    dtype = DType.parse(args.dtype)
    val = _parse_cli_value(args.value, dtype)
    try:
        entry = ledger.record(
            args.key,
            val,
            args.provenance,
            dtype=dtype,
            ci_half_width=args.ci,
            description=args.description or "",
            allow_overwrite=args.overwrite,
        )
    except (ProvenanceViolationError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    ledger.save(ledger_path, sqlite_path=args.sqlite)
    print(
        f"Recorded {entry.key} = {entry.value!r} ({entry.dtype.value}, {entry.provenance.value}) "
        f"[sha256={entry.entry_hash[:12]}...]"
    )
    return 0


def cmd_compile(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        compiler = NumberBankCompiler(
            default_decimals=args.decimals,
            default_pct_decimals=args.pct_decimals,
        )
        res = compiler.compile_file(
            args.template,
            ledger,
            args.output,
            sourcemap_path=args.sourcemap,
        )
    except (CompilationError, LedgerIntegrityError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Compiled {args.template} -> {args.output} "
        f"({res.expanded_count} macros expanded, {len(res.manifest.bindings)} numeric spans bound)."
    )
    if args.sourcemap:
        print(f"Source-Map Manifest saved to {args.sourcemap}")
    return 0


def cmd_export_macros(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
    except (LedgerIntegrityError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    compiler = NumberBankCompiler(
        default_decimals=args.decimals,
        default_pct_decimals=args.pct_decimals,
    )
    compiler.export_overleaf_macros(ledger, args.output)
    print(
        f"Exported Overleaf macros for {len(ledger)} ledger keys -> {args.output} "
        f"(ledger sha256={ledger.digest()[:12]}...)"
    )
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
    except (LedgerIntegrityError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    gate = NumberBankGate(
        d_min=args.d_min,
        check_structural=not args.no_structural,
    )
    report = gate.check_file(
        args.manuscript,
        ledger,
        sourcemap_path=args.sourcemap,
        bib_paths=args.bib,
        structural_only=args.structural_only,
    )

    if args.badge:
        badge = report.badge()
        badge.save(args.badge)

    if args.sarif_out:
        Path(args.sarif_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.sarif_out).write_text(
            json.dumps(report.to_sarif(), indent=2) + "\n", encoding="utf-8"
        )

    if args.markdown_out:
        Path(args.markdown_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.markdown_out).write_text(report.format_markdown_summary(), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif args.format == "sarif":
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.format == "github":
        ann = report.format_github_annotations()
        if ann:
            print(ann)
        md = report.format_markdown_summary()
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_file:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(md + "\n")
        print(md)
    else:
        status = "PASS (Ledger-Verified)" if report.passed else "BLOCKED (Integrity Gate Failed)"
        print(f"NumberBank Gate: {status}")
        print(f"  Manuscript:         {report.manuscript_path}")
        print(f"  Numerals gated:     {report.numerals_gated}")
        print(f"  Untraced numerals:  {report.untraced_count}")
        print(f"  Structural faults:  {report.structural_fault_count}")
        print(f"  Ledger SHA-256:     {report.ledger_sha256[:16]}...")
        for u in report.untraced:
            print(
                f"  [UNTRACED] {report.manuscript_path}:{u.line}:{u.column} "
                f"literal={u.raw!r} ({u.diagnosis.category}) — {u.diagnosis.detail}"
            )
        for sf in report.structural_faults:
            print(
                f"  [STRUCT]   {report.manuscript_path}:{sf.line}:{sf.column} "
                f"({sf.fault_type}) — {sf.message}"
            )
        for mk in report.missing_macro_keys:
            print(f"  [MACRO]    Missing ledger key referenced by \\nb{{{mk}}}")

    return 0 if report.passed else 1


def cmd_verify_ledger(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=False)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    rep = ledger.verify_integrity()
    if args.json:
        print(
            json.dumps(
                {
                    "valid": rep.valid,
                    "entry_count": rep.entry_count,
                    "ledger_sha256": rep.ledger_sha256,
                    "recorded_sha256": rep.recorded_sha256,
                    "tampered_keys": list(rep.tampered_keys),
                    "message": rep.message,
                },
                indent=2,
            )
        )
    else:
        print(rep.message)
    return 0 if rep.valid else 1


def cmd_demo(args: argparse.Namespace) -> int:
    pace = 0.0 if args.fast else args.pace
    ok = run_demo(pace_seconds=pace, use_color=not args.no_color)
    return 0 if ok else 1


def cmd_benchmark(args: argparse.Namespace) -> int:
    prov = Provenance.parse(args.provenance)
    harness = BenchmarkHarness(d_min=args.d_min, provenance=prov)
    summary = harness.run(
        args.corpus,
        n_seeds=args.seeds,
        mode=args.mode,
        output_ledger=args.output_ledger,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "n_papers_gated": summary.n_papers_gated,
                    "total_numerals_gated": summary.total_numerals_gated,
                    "mean_numerals_per_paper": summary.mean_numerals_per_paper,
                    "numeric_caught": summary.numeric_caught,
                    "numeric_trials": summary.numeric_trials,
                    "structural_caught": summary.structural_caught,
                    "structural_trials": summary.structural_trials,
                    "structural_only_numeric_caught": summary.structural_only_numeric_caught,
                    "benign_false_alarms": summary.benign_false_alarms,
                    "benign_trials": summary.benign_trials,
                    "overall_ci": [summary.overall_ci.lower, summary.overall_ci.upper],
                    "numeric_ci": [summary.numeric_ci.lower, summary.numeric_ci.upper],
                    "structural_ci": [summary.structural_ci.lower, summary.structural_ci.upper],
                    "false_alarm_ci": [summary.false_alarm_ci.lower, summary.false_alarm_ci.upper],
                    "uplift_ci": [summary.uplift_ci_low, summary.uplift_ci_high],
                    "fisher_p": summary.fisher_p,
                    "mcnemar_chi2": summary.mcnemar_chi2,
                    "mcnemar_p": summary.mcnemar_p,
                    "predicates": summary.predicates,
                    "ledger_sha256": summary.ledger.digest(),
                },
                indent=2,
            )
        )
    else:
        print(summary.format_report())
        if args.output_ledger:
            print(f"\nSaved cryptographic benchmark ledger ({len(summary.ledger)} keys) -> {args.output_ledger}")
    return 0


def cmd_version(_args: argparse.Namespace) -> int:
    from numberbank import __version__

    print(f"numberbank {__version__}")
    print("Paper: Mechanised Integrity Gates for Machine-Generated Papers (arXiv:2612.08443)")
    print("Venue: NeurIPS 2026 Workshop on AI-Native Academia")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="numberbank",
        description="NumberBank: Mechanised Integrity Gate & Anti-Fabrication Validator for LaTeX Papers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold ledger, Overleaf macros, and GitHub Action workflow.")
    p_init.add_argument("--dir", default=".", help="Target project directory (default: current dir).")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing scaffold files.")
    p_init.set_defaults(func=cmd_init)

    p_rec = sub.add_parser("record", help="Record a provenance-checked measurement in a ledger.")
    p_rec.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_rec.add_argument("--key", required=True, help="Hierarchical namespace key (e.g. metrics/accuracy).")
    p_rec.add_argument("--value", required=True, help="Recorded value.")
    p_rec.add_argument(
        "--dtype",
        default="float",
        choices=["int", "float", "pct", "bool", "str"],
        help="Scalar type tau_m (default: float).",
    )
    p_rec.add_argument(
        "--provenance",
        required=True,
        help="Mandatory provenance class: REAL_DATA, SYNTH_GT, or SIMULATED.",
    )
    p_rec.add_argument("--ci", type=float, default=None, help="Optional 95% CI half-width sigma_m.")
    p_rec.add_argument("--description", default="", help="Measurement description.")
    p_rec.add_argument("--sqlite", default=None, help="Optional companion SQLite path.")
    p_rec.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing key.")
    p_rec.set_defaults(func=cmd_record)

    p_comp = sub.add_parser("compile", help="Pass 1: expand \\nb{k} macros and emit Source-Map Manifest.")
    p_comp.add_argument("template", help="Input LaTeX template (.tmpl.tex).")
    p_comp.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_comp.add_argument("-o", "--output", required=True, help="Output compiled .tex path.")
    p_comp.add_argument("--sourcemap", default=None, help="Optional output source_map.json path.")
    p_comp.add_argument("--decimals", type=int, default=3, help="Default decimal digits for floats.")
    p_comp.add_argument("--pct-decimals", type=int, default=2, help="Default decimal digits for percentages.")
    p_comp.add_argument("--no-verify-ledger", action="store_true", help="Skip SHA-256 ledger check.")
    p_comp.set_defaults(func=cmd_compile)

    p_ovl = sub.add_parser("export-macros", help="Export pure-LaTeX Overleaf macros (numberbank_macros.tex).")
    p_ovl.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_ovl.add_argument("-o", "--output", default="numberbank_macros.tex", help="Output .tex macro file.")
    p_ovl.add_argument("--decimals", type=int, default=3)
    p_ovl.add_argument("--pct-decimals", type=int, default=2)
    p_ovl.add_argument("--no-verify-ledger", action="store_true")
    p_ovl.set_defaults(func=cmd_export_macros)

    p_chk = sub.add_parser("check", help="Pass 2: verify every empirical numeral & structural integrity.")
    p_chk.add_argument("manuscript", help="Path to LaTeX manuscript (.tex).")
    p_chk.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_chk.add_argument("--sourcemap", default=None, help="Optional Pass 1 source_map.json.")
    p_chk.add_argument("--bib", action="append", default=None, help="Optional .bib file(s) for citation checks.")
    p_chk.add_argument("--d-min", type=int, default=1, help="Minimum decimal digits for float/pct (Eq. 3).")
    p_chk.add_argument("--no-structural", action="store_true", help="Disable structural LaTeX checks.")
    p_chk.add_argument("--structural-only", action="store_true", help="Run structural baseline only.")
    p_chk.add_argument("--no-verify-ledger", action="store_true", help="Skip SHA-256 ledger check.")
    p_chk.add_argument(
        "--format",
        default="text",
        choices=["text", "json", "github", "sarif"],
        help="Output format (default: text).",
    )
    p_chk.add_argument("--badge", default=None, help="Write Tier-2 Reviewer Audit Badge JSON to path.")
    p_chk.add_argument("--sarif-out", default=None, help="Write SARIF 2.1.0 report to path.")
    p_chk.add_argument("--markdown-out", default=None, help="Write Markdown PR summary to path.")
    p_chk.set_defaults(func=cmd_check)

    p_ver = sub.add_parser("verify-ledger", help="Verify cryptographic SHA-256 integrity of a ledger.")
    p_ver.add_argument("ledger", help="Path to ledger.json or ledger.db.")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ver.set_defaults(func=cmd_verify_ledger)

    p_demo = sub.add_parser("demo", help="Run the 60-second live anti-fabrication & rounding-drift demo.")
    p_demo.add_argument("--fast", action="store_true", help="Run immediately with no dramatic pauses.")
    p_demo.add_argument("--pace", type=float, default=1.2, help="Pause seconds per scene (default: 1.2).")
    p_demo.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    p_demo.set_defaults(func=cmd_demo)

    p_bench = sub.add_parser("benchmark", help="Run the 13-fault + 7-benign adversarial benchmark suite.")
    p_bench.add_argument("corpus", help="Directory containing wired paper subdirectories.")
    p_bench.add_argument("--seeds", type=int, default=3, help="Independent repetitions n_seeds (default: 3).")
    p_bench.add_argument("--mode", default="reduced", help="Compute regime label (default: reduced).")
    p_bench.add_argument("--d-min", type=int, default=1)
    p_bench.add_argument("--provenance", default="SYNTH_GT", help="Provenance class for benchmark ledger.")
    p_bench.add_argument("--output-ledger", default=None, help="Save complete benchmark ledger JSON.")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON summary.")
    p_bench.set_defaults(func=cmd_benchmark)

    p_v = sub.add_parser("version", help="Display NumberBank version and paper citation.")
    p_v.set_defaults(func=cmd_version)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
