"""Frictionless CLI for NumberBank (`numberbank` / `nb`) v3.0.0 (28 commands).

Commands:
  numberbank init                Scaffold ledger.json, numberbank.toml, Overleaf macros & GitHub Action
  numberbank record              Record a provenance-checked scalar measurement into a ledger
  numberbank derive              Define a cryptographically verified derived algebraic metric
  numberbank import              Import metrics from CSV/TSV/JSON/JSONL/W&B/MLflow/PyTorch Lightning
  numberbank compile             Pass 1: expand \\nb{k} macros and emit Source-Map Manifest M_D
  numberbank export-macros       Generate pure-LaTeX numberbank_macros.tex for Overleaf
  numberbank check               Pass 2: gate manuscript(s) (numerals, structural, security, claims, figures)
  numberbank fix                 Deterministic quick-fix auto-remediator for drifted numerals & spans
  numberbank check-figure        Audit SVG or PGFPlots figure against ledger & Tufte Lie Factor
  numberbank check-pdf           Audit compiled binary PDF text directly against a ledger (pure Python)
  numberbank merkle-prove        Emit RFC-6962 selective-disclosure Merkle provenance receipt
  numberbank verify-proof        Verify an RFC-6962 selective-disclosure Merkle receipt offline
  numberbank watch               Live file watcher re-gating your paper on every save
  numberbank migrate             Rewrite hand-typed numerals in a draft into \\nb{k} macros + diff
  numberbank audit-repo          Stage I + II hygiene & equilibrium audit across a workspace of papers
  numberbank table               Generate publication-ready booktabs LaTeX table from ledger keys
  numberbank provenance-table    Generate Appendix A provenance audit LaTeX table
  numberbank attest              Create Boundary I cryptographic attestation (ledger + scripts + datasets + git)
  numberbank verify-attestation  Verify a Boundary I cryptographic attestation bundle
  numberbank diff-ledger         Compare two experiment ledgers with exact numeric deltas
  numberbank verify-ledger       Verify SHA-256 cryptographic integrity of a ledger (Boundary I)
  numberbank demo                Run the 60-second live anti-fabrication & rounding-drift demo
  numberbank benchmark           Run the 13-fault + 7-benign adversarial mutation benchmark suite
  numberbank compare-baselines   Run the 6-system v2 head-to-head benchmark (21 faults x 10 benign)
  numberbank compare-v3          Run the 8-system v3 head-to-head benchmark (30 faults x 12 benign)
  numberbank plot                Render zero-dependency publication SVG figures from results JSON
  numberbank perf                Run throughput micro-benchmark (AST + LedgerMatcherIndex speedup)
  numberbank version             Print package version and citation metadata
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

from numberbank.attestation import create_attestation, diff_ledgers, verify_attestation
from numberbank.autofix import autofix_manuscript
from numberbank.benchmark import BenchmarkHarness
from numberbank.compiler import CompilationError, NumberBankCompiler, SourceMapManifest
from numberbank.config import DEFAULT_CONFIG_TEMPLATE, load_config
from numberbank.demo import run_demo
from numberbank.figure_gate import audit_pgfplots_in_latex, audit_svg_file
from numberbank.gate import NumberBankGate
from numberbank.importers import import_csv_metrics, import_json_metrics
from numberbank.integrations import (
    import_lightning_csv,
    import_mlflow_run,
    import_wandb_summary,
)
from numberbank.ledger import (
    DType,
    Ledger,
    LedgerIntegrityError,
    Provenance,
    ProvenanceViolationError,
)
from numberbank.matcher import LedgerMatcherIndex, match_literal_to_entry, parse_numeric_token
from numberbank.merkle import ledger_from_verified_receipt, verify_merkle_receipt
from numberbank.migrate import audit_repository, migrate_manuscript
from numberbank.pdf_audit import audit_pdf_against_ledger
from numberbank.project import discover_project_files, gate_project
from numberbank.tables import generate_booktabs_table, generate_provenance_table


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

    cfg_path = root / "numberbank.toml"
    if not cfg_path.exists() or args.force:
        cfg_path.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")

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
      - uses: Bilwasiva/numberbank@v3
        with:
          manuscript: paper.tex
          ledger: ledger.json
          recursive: "true"
          generate-badge: "true"
""",
            encoding="utf-8",
        )

    print(f"Initialized NumberBank project in {root}:")
    print(f"  - Config:          {cfg_path}")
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


def cmd_import(args: argparse.Namespace) -> int:
    src = Path(args.source)
    ledger_path = Path(args.ledger)
    if ledger_path.exists():
        ledger = Ledger.load(ledger_path, verify=True, strict_write_once=not args.overwrite)
    else:
        ledger = Ledger(strict_write_once=not args.overwrite)

    pct_keys = [k.strip() for k in (args.pct_keys or "").split(",") if k.strip()]
    try:
        if args.mlflow or (src.is_dir() and (src / "metrics").is_dir()):
            entries = import_mlflow_run(
                src,
                ledger,
                args.provenance,
                prefix=args.prefix or "mlflow",
                pct_keys=pct_keys,
                allow_overwrite=args.overwrite,
            )
        elif args.wandb or src.name == "wandb-summary.json":
            entries = import_wandb_summary(
                src,
                ledger,
                args.provenance,
                prefix=args.prefix or "wandb",
                pct_keys=pct_keys,
                allow_overwrite=args.overwrite,
            )
        elif args.lightning:
            entries = import_lightning_csv(
                src,
                ledger,
                args.provenance,
                prefix=args.prefix or "lightning",
                pct_keys=pct_keys,
                allow_overwrite=args.overwrite,
            )
        elif src.suffix.lower() in (".csv", ".tsv"):
            entries = import_csv_metrics(
                src,
                ledger,
                args.provenance,
                prefix=args.prefix,
                row_col=args.row_col,
                pct_keys=pct_keys,
                aggregate_seeds=args.aggregate_seeds,
                allow_overwrite=args.overwrite,
            )
        else:
            entries = import_json_metrics(
                src,
                ledger,
                args.provenance,
                prefix=args.prefix,
                pct_keys=pct_keys,
                aggregate_jsonl=args.aggregate_seeds,
                allow_overwrite=args.overwrite,
            )
    except (FileNotFoundError, ProvenanceViolationError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    ledger.save(ledger_path, sqlite_path=args.sqlite)
    print(
        f"Imported {len(entries)} entries from {src} -> {ledger_path} "
        f"(total={len(ledger)}, sha256={ledger.digest()[:12]}...)"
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


def _resolve_check_settings(args: argparse.Namespace):
    cfg = load_config(args.config) if (args.config or not args.no_config) else load_config(None)
    if args.no_config and not args.config:
        from numberbank.config import NumberBankConfig
        cfg = NumberBankConfig()
    manuscript = args.manuscript or cfg.manuscript
    ledger_path = args.ledger or cfg.ledger
    sourcemap = args.sourcemap or cfg.sourcemap
    bib = args.bib if args.bib is not None else (list(cfg.bib) if cfg.bib else None)
    d_min = args.d_min if args.d_min is not None else cfg.d_min
    recursive = (
        False
        if args.no_recursive
        else (True if args.recursive else cfg.recursive)
    )
    check_structural = False if args.no_structural else cfg.check_structural
    badge = args.badge or cfg.badge
    sarif_out = args.sarif_out or cfg.sarif
    extra_exempt = cfg.extra_exempt_commands
    return manuscript, ledger_path, sourcemap, bib, d_min, recursive, check_structural, badge, sarif_out, extra_exempt


def cmd_check(args: argparse.Namespace) -> int:
    try:
        (
            manuscript,
            ledger_path,
            sourcemap,
            bib,
            d_min,
            recursive,
            check_structural,
            badge_path,
            sarif_out,
            extra_exempt,
        ) = _resolve_check_settings(args)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not manuscript or (not ledger_path and not args.merkle_receipt):
        print(
            "ERROR: Both manuscript path and --ledger (or --merkle-receipt) are required "
            "(or configure them in numberbank.toml).",
            file=sys.stderr,
        )
        return 2

    try:
        if args.merkle_receipt and not args.ledger:
            ledger = ledger_from_verified_receipt(
                args.merkle_receipt,
                expected_root=args.merkle_root,
            )
        else:
            ledger = Ledger.load(ledger_path, verify=not args.no_verify_ledger)
            if args.merkle_receipt:
                v_res = verify_merkle_receipt(
                    args.merkle_receipt,
                    expected_root=args.merkle_root or ledger.merkle_root(),
                )
                if not v_res.valid:
                    print(f"ERROR: {v_res.message}", file=sys.stderr)
                    return 2
    except (LedgerIntegrityError, FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    gate = NumberBankGate(
        d_min=d_min,
        check_structural=check_structural,
        check_security=not args.no_security,
        check_claims=not args.no_claims,
        check_figures=not args.no_figures,
        check_tables=not getattr(args, "no_tables", False),
        check_forensics=not getattr(args, "no_forensics", False),
        check_cross_modal=not getattr(args, "no_cross_modal", False),
        extra_exempt_commands=extra_exempt,
    )
    multi = gate_project(
        manuscript,
        ledger,
        gate=gate,
        sourcemap_path=sourcemap,
        bib_paths=bib,
        recursive=recursive,
        structural_only=args.structural_only,
    )

    prereg_failed = False
    prereg_rep = None
    if getattr(args, "prereg", None):
        from numberbank.preregister import verify_preregistration

        ms_text = Path(manuscript).read_text(encoding="utf-8", errors="replace") if Path(manuscript).is_file() else None
        prereg_rep = verify_preregistration(
            args.prereg,
            ledger,
            manuscript_source=ms_text,
            run_log_path=getattr(args, "run_log", None),
            d_min=d_min,
        )
        prereg_failed = prereg_rep.blocks

    if badge_path:
        multi.badge().save(badge_path)
    if sarif_out:
        Path(sarif_out).parent.mkdir(parents=True, exist_ok=True)
        Path(sarif_out).write_text(json.dumps(multi.to_sarif(), indent=2) + "\n", encoding="utf-8")
    if args.junit_out:
        Path(args.junit_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.junit_out).write_text(multi.to_junit_xml(), encoding="utf-8")
    if args.markdown_out:
        Path(args.markdown_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.markdown_out).write_text(multi.format_markdown_summary(), encoding="utf-8")

    # Preserve single-file JSON schema cleanly when gating 1 file with no missing includes
    single_rep = multi.files[0] if (len(multi.files) == 1 and not multi.missing_includes) else None
    overall_passed = multi.passed and (not prereg_failed)

    if args.format == "json":
        payload = single_rep.to_dict() if single_rep is not None else multi.to_dict()
        if prereg_rep is not None:
            payload["preregistration"] = prereg_rep.to_dict()
            if prereg_failed:
                payload["status"] = "BLOCKED"
        print(json.dumps(payload, indent=2))
    elif args.format == "sarif":
        print(json.dumps(multi.to_sarif(), indent=2))
    elif args.format == "junit":
        print(multi.to_junit_xml(), end="")
    elif args.format == "github":
        ann = multi.format_github_annotations()
        if ann:
            print(ann)
        md = multi.format_markdown_summary()
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_file:
            with open(summary_file, "a", encoding="utf-8") as fh:
                fh.write(md + "\n")
        print(md)
    else:
        status = "PASS (Ledger-Verified)" if overall_passed else "BLOCKED (Integrity Gate Failed)"
        print(f"NumberBank Gate: {status}")
        print(f"  Manuscript:         {multi.root_manuscript} ({len(multi.files)} file(s))")
        print(f"  Numerals gated:     {multi.numerals_gated}")
        print(f"  Untraced numerals:  {multi.untraced_count}")
        print(f"  Structural faults:  {multi.structural_fault_count}")
        print(f"  Security faults:    {multi.security_fault_count}")
        print(f"  Claim faults:       {multi.claim_fault_count}")
        print(f"  Figure faults:      {multi.figure_fault_count}")
        print(f"  Table algebra:      {multi.table_fault_count}")
        print(f"  Forensic faults:    {multi.forensic_fault_count}")
        print(f"  Cross-modal faults: {multi.cross_modal_fault_count}")
        print(f"  Ledger SHA-256:     {multi.ledger_sha256[:16]}...")
        for src, tgt in multi.missing_includes:
            print(f"  [INCLUDE]  {src}: included LaTeX file '{tgt}' not found.")
        for rep in multi.files:
            for u in rep.untraced:
                print(
                    f"  [UNTRACED] {rep.manuscript_path}:{u.line}:{u.column} "
                    f"literal={u.raw!r} ({u.diagnosis.category}) — {u.diagnosis.detail}"
                )
            for sf in rep.structural_faults:
                print(
                    f"  [STRUCT]   {rep.manuscript_path}:{sf.line}:{sf.column} "
                    f"({sf.fault_type}) — {sf.message}"
                )
            for sec in rep.security_faults:
                print(
                    f"  [SECURITY] {rep.manuscript_path}:{sec.line}:{sec.column} "
                    f"({sec.fault_type}) — {sec.message}"
                )
            for cf in rep.claim_faults:
                print(
                    f"  [CLAIM]    {rep.manuscript_path}:{cf.line}:{cf.column} "
                    f"({cf.fault_type}) — {cf.message}"
                )
            for ff in rep.figure_faults:
                print(
                    f"  [FIGURE]   {ff.source_path}:{ff.line} "
                    f"({ff.fault_type}) — {ff.message}"
                )
            for tf in rep.table_faults:
                print(
                    f"  [TABLE]    {rep.manuscript_path}:{tf.line}:{tf.column} "
                    f"({tf.fault_type}) — {tf.message}"
                )
            for fr in rep.forensic_faults:
                print(
                    f"  [FORENSIC] {rep.manuscript_path}:{fr.line}:{fr.column} "
                    f"({fr.fault_type}) — {fr.message}"
                )
            for xm in rep.cross_modal_faults:
                print(
                    f"  [X-MODAL]  {rep.manuscript_path}:{xm.line}:{xm.column} "
                    f"({xm.fault_type}) — {xm.message}"
                )
            for mk in rep.missing_macro_keys:
                print(f"  [MACRO]    {rep.manuscript_path}: Missing ledger key \\nb{{{mk}}}")
        if prereg_rep is not None:
            print(prereg_rep.format_report())

    return 0 if overall_passed else 1


def cmd_watch(args: argparse.Namespace) -> int:
    ledger_path = Path(args.ledger)
    root_tex = Path(args.manuscript)
    gate = NumberBankGate(d_min=args.d_min, check_structural=not args.no_structural)

    def _snapshot_mtimes() -> Dict[Path, float]:
        files: List[Path] = [ledger_path]
        if root_tex.exists():
            graph = discover_project_files(root_tex, extra_bib_paths=args.bib, recursive=not args.no_recursive)
            files.extend(graph.tex_files)
            files.extend(graph.bib_files)
        mtimes: Dict[Path, float] = {}
        for p in files:
            try:
                mtimes[p] = p.stat().st_mtime
            except OSError:
                pass
        return mtimes

    def _run_once() -> int:
        t0 = time.perf_counter()
        ledger = Ledger.load(ledger_path, verify=True)
        multi = gate_project(
            root_tex,
            ledger,
            gate=gate,
            sourcemap_path=args.sourcemap,
            bib_paths=args.bib,
            recursive=not args.no_recursive,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        tag = "PASS" if multi.passed else "BLOCKED"
        print(
            f"[watch] {tag} | files={len(multi.files)} | gated={multi.numerals_gated} | "
            f"untraced={multi.untraced_count} | structural={multi.structural_fault_count} ({ms:.1f} ms)",
            flush=True,
        )
        for rep in multi.files:
            for u in rep.untraced:
                print(f"  -> {rep.manuscript_path}:{u.line}:{u.column} {u.raw!r} [{u.diagnosis.category}]", flush=True)
            for sf in rep.structural_faults:
                print(f"  -> {rep.manuscript_path}:{sf.line}:{sf.column} [{sf.fault_type}] {sf.message}", flush=True)
        return 0 if multi.passed else 1

    last_snap = _snapshot_mtimes()
    code = _run_once()
    if args.once:
        return code

    print(f"Watching {len(last_snap)} file(s) every {args.interval:.1f}s (Ctrl+C to stop)...", flush=True)
    try:
        while True:
            time.sleep(args.interval)
            cur = _snapshot_mtimes()
            if cur != last_snap:
                last_snap = cur
                _run_once()
    except KeyboardInterrupt:
        print("\nStopped NumberBank watch mode.")
        return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        src_path = Path(args.manuscript)
        source = src_path.read_text(encoding="utf-8")
    except (LedgerIntegrityError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    res = migrate_manuscript(
        source,
        ledger,
        d_min=args.d_min,
        filename=src_path.name,
        skip_ambiguous=args.skip_ambiguous,
    )
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(res.migrated_source, encoding="utf-8")
        print(f"Wrote migrated template -> {out}")
    print(res.format_summary())
    if args.diff and res.unified_diff:
        print("\n" + res.unified_diff)
    return 0 if not res.issues else 1


def cmd_audit_repo(args: argparse.Namespace) -> int:
    try:
        report = audit_repository(args.directory, d_min=args.d_min)
    except (FileNotFoundError, LedgerIntegrityError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_report())
    return 0 if report.n_wired_blocked == 0 else 1


def cmd_table(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        tex = generate_booktabs_table(
            ledger,
            prefix=args.prefix,
            caption=args.caption,
            label=args.label,
            decimals=args.decimals,
            pct_decimals=args.pct_decimals,
            bold_best=not args.no_bold_best,
            include_ci=args.ci,
            use_macros=args.macros,
        )
    except (FileNotFoundError, LedgerIntegrityError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(tex, encoding="utf-8")
        print(f"Wrote booktabs LaTeX table -> {out}")
    else:
        print(tex)
    return 0


def cmd_provenance_table(args: argparse.Namespace) -> int:
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        tex = generate_provenance_table(
            ledger,
            caption=args.caption,
            label=args.label,
            include_hash=not args.no_hash,
            decimals=args.decimals,
        )
    except (FileNotFoundError, LedgerIntegrityError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(tex, encoding="utf-8")
        print(f"Wrote Appendix A provenance table -> {out}")
    else:
        print(tex)
    return 0


def cmd_attest(args: argparse.Namespace) -> int:
    try:
        bundle = create_attestation(
            args.ledger,
            scripts=args.script or (),
            datasets=args.data or (),
            output_path=args.output,
            command=args.command_str or "",
        )
    except (FileNotFoundError, LedgerIntegrityError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        f"Created Boundary I attestation -> {args.output} "
        f"(sha256={bundle['attestation_sha256'][:16]}..., "
        f"scripts={len(bundle['scripts'])}, datasets={len(bundle['datasets'])})"
    )
    return 0


def cmd_verify_attestation(args: argparse.Namespace) -> int:
    try:
        res = verify_attestation(args.attestation, check_files=not args.bundle_only)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "attestation_sha256": res.attestation_sha256,
                    "ledger_valid": res.ledger_valid,
                    "mismatched_files": list(res.mismatched_files),
                    "missing_files": list(res.missing_files),
                    "message": res.message,
                },
                indent=2,
            )
        )
    else:
        print(res.message)
    return 0 if res.valid else 1


def cmd_diff_ledger(args: argparse.Namespace) -> int:
    try:
        old_l = Ledger.load(args.old_ledger, verify=not args.no_verify_ledger)
        new_l = Ledger.load(args.new_ledger, verify=not args.no_verify_ledger)
    except (FileNotFoundError, LedgerIntegrityError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    diff = diff_ledgers(old_l, new_l)
    if args.format == "json":
        print(json.dumps(diff.to_dict(), indent=2))
    elif args.format == "markdown":
        print(diff.format_markdown())
    else:
        print(diff.format_text())
    return 0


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


def cmd_perf(args: argparse.Namespace) -> int:
    """Micro-benchmark AST + LedgerMatcherIndex throughput vs. linear scan."""
    n_keys = args.keys
    n_queries = args.queries
    ledger = Ledger(name="perf_synth")
    tokens = []
    for i in range(n_keys):
        if i % 3 == 0:
            ledger.record(f"int/k_{i}", 1000 + i, Provenance.SYNTH_GT, dtype=DType.INT)
            if len(tokens) < n_queries:
                tokens.append(parse_numeric_token(str(1000 + i)))
        else:
            val = round(0.1001 + (i * 0.0017), 4)
            ledger.record(f"flt/k_{i}", val, Provenance.SYNTH_GT, dtype=DType.FLOAT)
            if len(tokens) < n_queries:
                tokens.append(parse_numeric_token(f"{val:.4f}"))

    entries = ledger.numeric_entries()
    t0 = time.perf_counter()
    idx = LedgerMatcherIndex(entries, d_min=1)
    build_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    indexed_hits = sum(1 for tok in tokens if idx.find_match(tok) is not None)
    idx_ms = (time.perf_counter() - t1) * 1000.0

    t2 = time.perf_counter()
    linear_hits = 0
    for tok in tokens:
        for e in entries:
            if match_literal_to_entry(tok, e, d_min=1).matched:
                linear_hits += 1
                break
    lin_ms = (time.perf_counter() - t2) * 1000.0

    speedup = (lin_ms / idx_ms) if idx_ms > 0 else 1.0
    print(f"NumberBank Matcher Throughput ({n_keys} ledger keys, {len(tokens)} literal lookups):")
    print(f"  Index build time:     {build_ms:.2f} ms")
    print(f"  Indexed lookup:       {idx_ms:.2f} ms ({indexed_hits}/{len(tokens)} hits)")
    print(f"  Linear scan baseline: {lin_ms:.2f} ms ({linear_hits}/{len(tokens)} hits)")
    print(f"  Speedup:              {speedup:.1f}x")
    return 0 if indexed_hits == linear_hits else 1


def cmd_derive(args: argparse.Namespace) -> int:
    """Register a cryptographically verifiable derived algebraic metric in a ledger."""
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        entry = ledger.define_derived(
            args.key,
            args.formula,
            dtype=args.dtype,
            description=args.description,
            allow_overwrite=args.overwrite,
        )
        ledger.save(args.ledger, sqlite_path=args.sqlite)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        f"Derived {entry.key} = {entry.value} ({entry.dtype.value}, {entry.provenance.value}) "
        f"from {args.formula!r} [sha256={entry.entry_hash[:12]}...]"
    )
    return 0


def cmd_compare_baselines(args: argparse.Namespace) -> int:
    """Run the 6-system head-to-head evaluation (21 fault classes x 10 benign controls)."""
    from numberbank.baselines import BASELINE_META, run_head_to_head_suite
    from numberbank.plots import render_baseline_comparison_svg, render_fault_heatmap_svg

    try:
        report = run_head_to_head_suite(args.corpus, d_min=args.d_min)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.svg_out:
        out_dir = Path(args.svg_out)
        out_dir.mkdir(parents=True, exist_ok=True)
        bar_rows = [
            {
                "label": report.scores[bid].label,
                "detection_rate": report.scores[bid].detection_rate,
                "detection_ci": (
                    report.scores[bid].detection_ci.lower,
                    report.scores[bid].detection_ci.upper,
                ),
                "specificity": report.scores[bid].specificity,
                "specificity_ci": (
                    report.scores[bid].specificity_ci.lower,
                    report.scores[bid].specificity_ci.upper,
                ),
            }
            for bid, _ in BASELINE_META
        ]
        render_baseline_comparison_svg(bar_rows, output_path=out_dir / "baseline_comparison.svg")
        fnames, blabels, matrix = report.heatmap_matrix()
        render_fault_heatmap_svg(fnames, blabels, matrix, output_path=out_dir / "fault_heatmap.svg")

    if args.json:
        print(
            json.dumps(
                {
                    "n_papers": report.n_papers,
                    "total_numerals_gated": report.total_numerals_gated,
                    "n_fault_classes": report.n_fault_classes,
                    "n_benign_classes": report.n_benign_classes,
                    "scores": {bid: report.scores[bid].to_dict() for bid, _ in BASELINE_META},
                },
                indent=2,
            )
        )
    else:
        print(report.format_report())
        if args.svg_out:
            print(f"Saved publication SVG figures -> {args.svg_out}")
    return 0


def cmd_plot(args: argparse.Namespace) -> int:
    """Generate zero-dependency publication SVG figures from an experiment results JSON."""
    from numberbank.plots import (
        render_baseline_comparison_svg,
        render_fault_heatmap_svg,
        render_scaling_curve_svg,
    )

    src = Path(args.results_json)
    if not src.exists():
        print(f"ERROR: Results JSON not found: {src}", file=sys.stderr)
        return 2
    data = json.loads(src.read_text(encoding="utf-8"))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = str(data.get("ledger_sha256", ""))
    generated: List[str] = []

    if "exp2" in data and "scores" in data["exp2"]:
        scores = data["exp2"]["scores"]
        rows = [
            {
                "label": s["label"],
                "detection_rate": s["detection_rate"],
                "detection_ci": tuple(s["detection_ci"]),
                "specificity": s["specificity"],
                "specificity_ci": tuple(s["specificity_ci"]),
            }
            for s in scores.values()
        ]
        p1 = out_dir / "baseline_comparison.svg"
        render_baseline_comparison_svg(rows, ledger_sha256=digest, output_path=p1)
        generated.append(str(p1))
        hm = data["exp2"].get("heatmap")
        if hm:
            p2 = out_dir / "fault_heatmap.svg"
            render_fault_heatmap_svg(
                hm["faults"], hm["baselines"], hm["matrix"], ledger_sha256=digest, output_path=p2
            )
            generated.append(str(p2))

    if "exp3" in data and "scaling_points" in data["exp3"]:
        p3 = out_dir / "scaling_curve.svg"
        render_scaling_curve_svg(data["exp3"]["scaling_points"], ledger_sha256=digest, output_path=p3)
        generated.append(str(p3))

    for g in generated:
        print(f"Generated SVG figure -> {g}")
    return 0 if generated else 1


def cmd_merkle_prove(args: argparse.Namespace) -> int:
    """Emit an RFC-6962 selective-disclosure Merkle provenance receipt for a ledger."""
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        keys = [k.strip() for k in args.keys.split(",") if k.strip()] if args.keys else None
        bundle = ledger.create_merkle_receipt(keys=keys, output_path=args.output)
    except (FileNotFoundError, LedgerIntegrityError, KeyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(bundle.to_dict(), indent=2))
    else:
        hidden = bundle.total_leaf_count - bundle.disclosed_count
        print(
            f"Created Merkle selective-disclosure receipt "
            f"({bundle.disclosed_count}/{bundle.total_leaf_count} keys disclosed, {hidden} hidden)"
        )
        print(f"  Merkle root:  {bundle.merkle_root}")
        if args.output:
            print(f"  Saved to:     {args.output}")
    return 0


def cmd_verify_proof(args: argparse.Namespace) -> int:
    """Verify an RFC-6962 selective-disclosure Merkle receipt offline."""
    try:
        res = verify_merkle_receipt(args.receipt, expected_root=args.root)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "merkle_root": res.merkle_root,
                    "verified_keys": list(res.verified_keys),
                    "failed_keys": list(res.failed_keys),
                    "total_leaf_count": res.total_leaf_count,
                    "hidden_leaf_count": res.hidden_leaf_count,
                    "message": res.message,
                },
                indent=2,
            )
        )
    else:
        print(res.message)
    return 0 if res.valid else 1


def cmd_check_figure(args: argparse.Namespace) -> int:
    """Audit an SVG figure or LaTeX PGFPlots file against a ledger and Tufte Lie Factor."""
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        fig_path = Path(args.figure)
        if not fig_path.exists():
            raise FileNotFoundError(f"Figure file not found: {fig_path}")
        if fig_path.suffix.lower() == ".svg":
            report = audit_svg_file(
                fig_path,
                ledger,
                d_min=args.d_min,
                lie_factor_tol=args.lie_factor_tol,
            )
        else:
            source = fig_path.read_text(encoding="utf-8", errors="replace")
            report = audit_pgfplots_in_latex(
                source,
                ledger,
                source_path=str(fig_path),
                d_min=args.d_min,
            )
    except (FileNotFoundError, LedgerIntegrityError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS (Figure-Verified)" if report.passed else "BLOCKED (Figure Integrity Fault)"
        print(f"NumberBank Figure Gate: {status}")
        print(f"  Figure:              {report.source_path}")
        print(f"  Plotted values:      {report.plotted_values_checked}")
        print(f"  Bar pairs checked:   {report.bar_pairs_checked}")
        print(f"  Max Lie-Factor dev:  {report.max_lie_factor_deviation:.4f}")
        print(f"  Faults:              {len(report.faults)}")
        for ff in report.faults:
            print(f"  [FIGURE] {ff.source_path}:{ff.line} ({ff.fault_type}) — {ff.message}")
    return 0 if report.passed else 1


def cmd_check_pdf(args: argparse.Namespace) -> int:
    """Audit a compiled binary PDF directly against a ledger using pure-Python extraction."""
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        exp_keys = (
            [k.strip() for k in args.expected_keys.split(",") if k.strip()]
            if args.expected_keys
            else None
        )
        report = audit_pdf_against_ledger(
            args.pdf,
            ledger,
            expected_keys=exp_keys,
            d_min=args.d_min,
            strict_untraced=not args.no_strict_untraced,
        )
    except (FileNotFoundError, LedgerIntegrityError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS (PDF-Verified)" if report.passed else "BLOCKED (PDF Integrity Fault)"
        print(f"NumberBank PDF Audit: {status}")
        print(f"  PDF file:              {report.pdf_path}")
        print(f"  Extracted characters:  {report.extracted_chars}")
        print(f"  Numerals found:        {report.numerals_found} ({report.matched_count} matched)")
        print(f"  Untraced numerals:     {len(report.untraced_numerals)}")
        print(f"  Expected keys OK:      {len(report.expected_keys_verified)}")
        print(f"  Expected keys missing: {len(report.expected_keys_missing)}")
        for mk in report.expected_keys_missing:
            print(f"  [MISSING_KEY] {mk}")
        for raw in report.untraced_numerals[:20]:
            print(f"  [UNTRACED_PDF] literal={raw!r}")
    return 0 if report.passed else 1


def cmd_fix(args: argparse.Namespace) -> int:
    """Deterministically auto-repair drifted numerals and Pass-1 bound spans."""
    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        src_path = Path(args.manuscript)
        source = src_path.read_text(encoding="utf-8")
        manifest = SourceMapManifest.load(args.sourcemap) if args.sourcemap else None
    except (FileNotFoundError, LedgerIntegrityError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    res = autofix_manuscript(
        source,
        ledger,
        manuscript_path=str(src_path),
        manifest=manifest,
        d_min=args.d_min,
        to_macro=args.to_macro,
    )

    out_target: Optional[Path] = None
    if args.output:
        out_target = Path(args.output)
    elif args.apply and res.patches:
        out_target = src_path

    if out_target is not None:
        out_target.parent.mkdir(parents=True, exist_ok=True)
        out_target.write_text(res.fixed_source, encoding="utf-8")

    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(res.format_summary())
        if out_target is not None:
            print(f"Wrote auto-repaired manuscript -> {out_target}")
        if args.diff and res.unified_diff:
            print("\n" + res.unified_diff)
    return 0 if res.fully_resolved else 1


def cmd_compare_v3(args: argparse.Namespace) -> int:
    """Run the 8-system v3.0 head-to-head benchmark (30 fault classes x 12 benign controls)."""
    from numberbank.benchmark_v3 import V3_BASELINE_META, run_v3_head_to_head_suite
    from numberbank.plots import render_baseline_comparison_svg, render_fault_heatmap_svg

    try:
        report = run_v3_head_to_head_suite(args.corpus, d_min=args.d_min)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.svg_out:
        out_dir = Path(args.svg_out)
        out_dir.mkdir(parents=True, exist_ok=True)
        bar_rows = [
            {
                "label": report.scores[bid].label,
                "detection_rate": report.scores[bid].detection_rate,
                "detection_ci": (
                    report.scores[bid].detection_ci.lower,
                    report.scores[bid].detection_ci.upper,
                ),
                "specificity": report.scores[bid].specificity,
                "specificity_ci": (
                    report.scores[bid].specificity_ci.lower,
                    report.scores[bid].specificity_ci.upper,
                ),
            }
            for bid, _ in V3_BASELINE_META
        ]
        render_baseline_comparison_svg(
            bar_rows,
            title="NumberBank v3.0 vs. 7 Verification Paradigms (30 Faults x 12 Benign)",
            output_path=out_dir / "v3_baseline_comparison.svg",
        )
        fnames, blabels, matrix = report.heatmap_matrix()
        render_fault_heatmap_svg(
            fnames,
            blabels,
            matrix,
            title="Per-Fault Detection Rate Across 30 Adversarial Classes (v3.0)",
            output_path=out_dir / "v3_fault_heatmap.svg",
        )

    if args.json:
        print(
            json.dumps(
                {
                    "n_papers": report.n_papers,
                    "total_numerals_gated": report.total_numerals_gated,
                    "n_fault_classes": report.n_fault_classes,
                    "n_benign_classes": report.n_benign_classes,
                    "scores": {bid: report.scores[bid].to_dict() for bid, _ in V3_BASELINE_META},
                    "category_breakdown": report.category_breakdown,
                },
                indent=2,
            )
        )
    else:
        print(report.format_report())
        if args.svg_out:
            print(f"Saved v3.0 publication SVG figures -> {args.svg_out}")
    return 0


def cmd_preregister(args: argparse.Namespace) -> int:
    """Create a tamper-evident Boundary 0 cryptographic preregistration plan (prereg.json)."""
    from numberbank.preregister import create_preregistration

    primary = [k.strip() for k in args.metrics.split(",") if k.strip()]
    baselines = [k.strip() for k in args.baselines.split(",") if k.strip()] if args.baselines else []
    datasets = [d.strip() for d in args.datasets.split(",") if d.strip()] if args.datasets else []
    hyps: List[Dict[str, str]] = []
    for h_spec in args.hypothesis or []:
        parts = [x.strip() for x in h_spec.split(":")]
        if len(parts) < 2:
            print(
                f"ERROR: Invalid --hypothesis {h_spec!r}. Use 'ours_key:baseline_key[:higher_is_better|lower_is_better]'.",
                file=sys.stderr,
            )
            return 2
        hyps.append(
            {
                "ours": parts[0],
                "baseline": parts[1],
                "direction": parts[2] if len(parts) >= 3 else "higher_is_better",
            }
        )

    plan = create_preregistration(
        args.study_name,
        primary_metrics=primary,
        baseline_metrics=baselines,
        required_datasets=datasets,
        min_seeds=args.min_seeds,
        hypotheses=hyps,
        alpha=args.alpha,
        script_path=args.script,
        output_path=args.output,
    )
    if args.json:
        print(json.dumps(plan.to_dict(), indent=2))
    else:
        print(f"Created Boundary 0 Preregistration Plan -> {args.output}")
        print(f"  Study:              {plan.study_name}")
        print(f"  Primary metrics:    {len(plan.primary_metrics)} ({', '.join(plan.primary_metrics)})")
        print(f"  Min seeds (K_min):  {plan.min_seeds}")
        print(f"  Hypotheses:         {len(plan.hypotheses)}")
        print(f"  Commitment SHA-256: {plan.commitment_sha256}")
    return 0


def cmd_verify_prereg(args: argparse.Namespace) -> int:
    """Verify ledger, optional run_log.jsonl, and optional manuscript against Boundary 0 prereg.json."""
    from numberbank.preregister import verify_preregistration

    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        ms_text = (
            Path(args.manuscript).read_text(encoding="utf-8", errors="replace")
            if args.manuscript
            else None
        )
        report = verify_preregistration(
            args.prereg,
            ledger,
            manuscript_source=ms_text,
            run_log_path=args.run_log,
            d_min=args.d_min,
        )
    except (FileNotFoundError, LedgerIntegrityError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_report())
    return 0 if report.passed else 1


def cmd_forensics(args: argparse.Namespace) -> int:
    """Standalone ledger-free forensic audit on ANY .tex, .md, or compiled .pdf paper."""
    from numberbank.forensics import audit_ledger_free
    from numberbank.pdf_audit import extract_pdf_text

    target = Path(args.target)
    if not target.is_file():
        print(f"ERROR: File not found: {target}", file=sys.stderr)
        return 2
    if target.suffix.lower() == ".pdf":
        ext = extract_pdf_text(target)
        source = ext.text
        is_latex = False
    else:
        source = target.read_text(encoding="utf-8", errors="replace")
        is_latex = target.suffix.lower() in (".tex", ".ltx")

    report = audit_ledger_free(source, source_path=str(target), is_latex=is_latex, alpha=args.alpha)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_report())
    return 0 if report.passed else 1


def cmd_check_rebuttal(args: argparse.Namespace) -> int:
    """Audit a companion rebuttal/appendix/slides document against the main paper ledger."""
    from numberbank.cross_modal import audit_companion_document, scan_cross_modal_faults

    try:
        ledger = Ledger.load(args.ledger, verify=not args.no_verify_ledger)
        reb_rep = audit_companion_document(args.companion, ledger, d_min=args.d_min)
        xm_rep = None
        if args.tex:
            tex_src = Path(args.tex).read_text(encoding="utf-8", errors="replace")
            xm_rep = scan_cross_modal_faults(tex_src)
    except (FileNotFoundError, LedgerIntegrityError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    passed = reb_rep.passed and (xm_rep.passed if xm_rep is not None else True)
    if args.json:
        payload: Dict[str, Any] = {"companion": reb_rep.to_dict(), "status": "PASS" if passed else "BLOCKED"}
        if xm_rep is not None:
            payload["manuscript_cross_modal"] = xm_rep.to_dict()
        print(json.dumps(payload, indent=2))
    else:
        verdict = "PASS (Rebuttal Ledger-Verified)" if passed else "BLOCKED (Cross-Modal / Rebuttal Fault)"
        print(f"NumberBank Companion & Cross-Modal Audit: {verdict}")
        print(f"  Companion doc:      {args.companion}")
        print(f"  Numerals checked:   {reb_rep.prose_claims} ({reb_rep.verified_links} verified)")
        print(f"  Companion faults:   {len(reb_rep.faults)}")
        for f in reb_rep.faults:
            print(f"  [REBUTTAL] {f.line}:{f.column} ({f.fault_type}) — {f.message}")
        if xm_rep is not None:
            print(f"  Table-Prose faults: {len(xm_rep.faults)}")
            for f in xm_rep.faults:
                print(f"  [X-MODAL]  {f.line}:{f.column} ({f.fault_type}) — {f.message}")
    return 0 if passed else 1


def cmd_compare_v4(args: argparse.Namespace) -> int:
    """Run the 10-system v4.0 head-to-head benchmark (42 fault classes x 15 benign controls)."""
    from numberbank.benchmark_v4 import V4_BASELINE_META, run_v4_head_to_head_suite
    from numberbank.plots import render_baseline_comparison_svg, render_fault_heatmap_svg

    try:
        report = run_v4_head_to_head_suite(args.corpus, d_min=args.d_min)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.svg_out:
        out_dir = Path(args.svg_out)
        out_dir.mkdir(parents=True, exist_ok=True)
        bar_rows = [
            {
                "label": report.scores[bid].label,
                "detection_rate": report.scores[bid].detection_rate,
                "detection_ci": (
                    report.scores[bid].detection_ci.lower,
                    report.scores[bid].detection_ci.upper,
                ),
                "specificity": report.scores[bid].specificity,
                "specificity_ci": (
                    report.scores[bid].specificity_ci.lower,
                    report.scores[bid].specificity_ci.upper,
                ),
            }
            for bid, _ in V4_BASELINE_META
        ]
        render_baseline_comparison_svg(
            bar_rows,
            title="NumberBank v4.0 vs. 9 Verification Paradigms (42 Faults x 15 Benign)",
            output_path=out_dir / "v4_baseline_comparison.svg",
        )
        fnames, blabels, matrix = report.heatmap_matrix()
        render_fault_heatmap_svg(
            fnames,
            blabels,
            matrix,
            title="Per-Fault Detection Rate Across 42 Adversarial Classes (v4.0)",
            output_path=out_dir / "v4_fault_heatmap.svg",
        )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.format_report())
        if args.svg_out:
            print(f"Saved v4.0 publication SVG figures -> {args.svg_out}")
    return 0


def cmd_version(_args: argparse.Namespace) -> int:
    from numberbank import __version__

    print(f"numberbank {__version__}")
    print("Paper: Mechanised Integrity Gates for Machine-Generated Papers (arXiv:2612.08443)")
    print("Venue: NeurIPS 2026 Workshop on AI-Native Academia")
    print("Demo:  https://bilwasiva.github.io/numberbank/")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="numberbank",
        description="NumberBank v4.0: Six-Boundary Cryptographic, Forensic, Algebraic & Cross-Modal Integrity Gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold ledger, numberbank.toml, Overleaf macros & GitHub Action.")
    p_init.add_argument("--dir", default=".", help="Target project directory (default: current dir).")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing scaffold files.")
    p_init.set_defaults(func=cmd_init)

    p_rec = sub.add_parser("record", help="Record a provenance-checked measurement in a ledger.")
    p_rec.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_rec.add_argument("--key", required=True, help="Hierarchical namespace key (e.g. metrics/accuracy).")
    p_rec.add_argument("--value", required=True, help="Recorded value.")
    p_rec.add_argument("--dtype", default="float", choices=["int", "float", "pct", "bool", "str"])
    p_rec.add_argument("--provenance", required=True, help="REAL_DATA, SYNTH_GT, or SIMULATED.")
    p_rec.add_argument("--ci", type=float, default=None, help="Optional 95% CI half-width sigma_m.")
    p_rec.add_argument("--description", default="", help="Measurement description.")
    p_rec.add_argument("--sqlite", default=None, help="Optional companion SQLite path.")
    p_rec.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing key.")
    p_rec.set_defaults(func=cmd_record)

    p_der = sub.add_parser("derive", help="Define a verified algebraic derived metric over existing ledger keys.")
    p_der.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_der.add_argument("--key", required=True, help="Derived key name (e.g. derived/speedup).")
    p_der.add_argument("--formula", required=True, help="Safe pure-math formula (e.g. \"`base/ms` / `ours/ms`\").")
    p_der.add_argument("--dtype", default="float", choices=["int", "float", "pct"])
    p_der.add_argument("--description", default="")
    p_der.add_argument("--sqlite", default=None)
    p_der.add_argument("--overwrite", action="store_true")
    p_der.add_argument("--no-verify-ledger", action="store_true")
    p_der.set_defaults(func=cmd_derive)

    p_imp = sub.add_parser("import", help="Import metrics from CSV/TSV/JSON/JSONL/W&B/MLflow/PyTorch Lightning.")
    p_imp.add_argument("source", help="Input .csv, .tsv, .json, .jsonl file, wandb-summary.json, or MLflow run dir.")
    p_imp.add_argument("--ledger", required=True, help="Target ledger.json or ledger.db.")
    p_imp.add_argument("--provenance", required=True, help="REAL_DATA, SYNTH_GT, or SIMULATED.")
    p_imp.add_argument("--prefix", default="", help="Optional namespace prefix (e.g. eval or models).")
    p_imp.add_argument("--row-col", default=None, help="Identifier column name for wide CSV tables.")
    p_imp.add_argument("--pct-keys", default="", help="Comma-separated column/key names to tag as pct.")
    p_imp.add_argument("--aggregate-seeds", action="store_true", help="Aggregate repeated rows into mean +/- 95% CI.")
    p_imp.add_argument("--wandb", action="store_true", help="Import a Weights & Biases wandb-summary.json file.")
    p_imp.add_argument("--mlflow", action="store_true", help="Import an MLflow local run directory (metrics/ + params/).")
    p_imp.add_argument("--lightning", action="store_true", help="Import a PyTorch Lightning CSVLogger metrics.csv file.")
    p_imp.add_argument("--sqlite", default=None, help="Optional companion SQLite path.")
    p_imp.add_argument("--overwrite", action="store_true")
    p_imp.set_defaults(func=cmd_import)

    p_comp = sub.add_parser("compile", help="Pass 1: expand \\nb{k} macros and emit Source-Map Manifest.")
    p_comp.add_argument("template", help="Input LaTeX template (.tmpl.tex).")
    p_comp.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_comp.add_argument("-o", "--output", required=True, help="Output compiled .tex path.")
    p_comp.add_argument("--sourcemap", default=None, help="Optional output source_map.json path.")
    p_comp.add_argument("--decimals", type=int, default=3)
    p_comp.add_argument("--pct-decimals", type=int, default=2)
    p_comp.add_argument("--no-verify-ledger", action="store_true")
    p_comp.set_defaults(func=cmd_compile)

    p_ovl = sub.add_parser("export-macros", help="Export pure-LaTeX Overleaf macros (numberbank_macros.tex).")
    p_ovl.add_argument("--ledger", required=True)
    p_ovl.add_argument("-o", "--output", default="numberbank_macros.tex")
    p_ovl.add_argument("--decimals", type=int, default=3)
    p_ovl.add_argument("--pct-decimals", type=int, default=2)
    p_ovl.add_argument("--no-verify-ledger", action="store_true")
    p_ovl.set_defaults(func=cmd_export_macros)

    p_chk = sub.add_parser("check", help="Pass 2: verify numerals, structural, security, semantic claims, and figures.")
    p_chk.add_argument("manuscript", nargs="?", default=None, help="Root manuscript (.tex, .md, .qmd, .ipynb, .typ); optional if set in numberbank.toml.")
    p_chk.add_argument("--ledger", default=None, help="Path to ledger.json or ledger.db.")
    p_chk.add_argument("--merkle-receipt", default=None, help="Optional RFC-6962 selective-disclosure merkle_receipt.json.")
    p_chk.add_argument("--merkle-root", default=None, help="Optional expected hex Merkle root for --merkle-receipt.")
    p_chk.add_argument("--config", default=None, help="Explicit path to numberbank.toml.")
    p_chk.add_argument("--no-config", action="store_true", help="Ignore auto-discovered numberbank.toml.")
    p_chk.add_argument("--sourcemap", default=None)
    p_chk.add_argument("--bib", action="append", default=None)
    p_chk.add_argument("--d-min", type=int, default=None)
    p_chk.add_argument("--recursive", action="store_true", help="Recursively gate \\input/\\include files (default).")
    p_chk.add_argument("--no-recursive", action="store_true", help="Check only the single root file.")
    p_chk.add_argument("--no-structural", action="store_true")
    p_chk.add_argument("--no-security", action="store_true", help="Disable Boundary II security evasion checks.")
    p_chk.add_argument("--no-claims", action="store_true", help="Disable deterministic semantic claim verification.")
    p_chk.add_argument("--no-figures", action="store_true", help="Disable PGFPlots figure coordinate & axis checks.")
    p_chk.add_argument("--no-tables", action="store_true", help="Disable LaTeX table algebra & bolding checks.")
    p_chk.add_argument("--no-forensics", action="store_true", help="Disable GRIM/GRIMMER/SPRITE & exact statcheck forensics.")
    p_chk.add_argument("--no-cross-modal", action="store_true", help="Disable cross-modal table-vs-prose verification.")
    p_chk.add_argument("--prereg", default=None, help="Optional Boundary 0 prereg.json plan to enforce.")
    p_chk.add_argument("--run-log", default=None, help="Optional hash-chained run_log.jsonl for --prereg.")
    p_chk.add_argument("--structural-only", action="store_true")
    p_chk.add_argument("--no-verify-ledger", action="store_true")
    p_chk.add_argument("--format", default="text", choices=["text", "json", "github", "sarif", "junit"])
    p_chk.add_argument("--badge", default=None)
    p_chk.add_argument("--sarif-out", default=None)
    p_chk.add_argument("--junit-out", default=None, help="Optional output path for JUnit XML report.")
    p_chk.add_argument("--markdown-out", default=None)
    p_chk.set_defaults(func=cmd_check)

    p_fix = sub.add_parser("fix", help="Deterministically auto-repair drifted numerals and bound spans.")
    p_fix.add_argument("manuscript", help="Manuscript file (.tex) to auto-repair.")
    p_fix.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_fix.add_argument("--sourcemap", default=None, help="Optional Pass 1 source_map.json.")
    p_fix.add_argument("--d-min", type=int, default=1)
    p_fix.add_argument("--to-macro", action="store_true", help="Replace drifted literals with \\nb{key} macros.")
    p_fix.add_argument("--apply", action="store_true", help="Write repairs in-place to the manuscript file.")
    p_fix.add_argument("-o", "--output", default=None, help="Write repaired manuscript to a new file.")
    p_fix.add_argument("--diff", action="store_true", help="Print unified diff.")
    p_fix.add_argument("--json", action="store_true")
    p_fix.add_argument("--no-verify-ledger", action="store_true")
    p_fix.set_defaults(func=cmd_fix)

    p_fig = sub.add_parser("check-figure", help="Audit an SVG or LaTeX PGFPlots figure against ledger & Tufte Lie Factor.")
    p_fig.add_argument("figure", help="Path to .svg or .tex figure file.")
    p_fig.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_fig.add_argument("--lie-factor-tol", type=float, default=0.06, help="Max |LF - 1| deviation (default: 0.06).")
    p_fig.add_argument("--d-min", type=int, default=1)
    p_fig.add_argument("--json", action="store_true")
    p_fig.add_argument("--no-verify-ledger", action="store_true")
    p_fig.set_defaults(func=cmd_check_figure)

    p_pdf = sub.add_parser("check-pdf", help="Audit a compiled binary PDF directly against a ledger (pure Python).")
    p_pdf.add_argument("pdf", help="Path to compiled .pdf file.")
    p_pdf.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_pdf.add_argument("--expected-keys", default="", help="Optional comma-separated ledger keys that must appear in the PDF.")
    p_pdf.add_argument("--d-min", type=int, default=1)
    p_pdf.add_argument("--no-strict-untraced", action="store_true", help="Only require expected keys instead of gating every PDF numeral.")
    p_pdf.add_argument("--json", action="store_true")
    p_pdf.add_argument("--no-verify-ledger", action="store_true")
    p_pdf.set_defaults(func=cmd_check_pdf)

    p_mp = sub.add_parser("merkle-prove", help="Emit an RFC-6962 selective-disclosure Merkle provenance receipt.")
    p_mp.add_argument("--ledger", required=True, help="Path to ledger.json or ledger.db.")
    p_mp.add_argument("--keys", default="", help="Comma-separated subset of ledger keys to disclose (default: all).")
    p_mp.add_argument("-o", "--output", default=None, help="Output merkle_receipt.json path.")
    p_mp.add_argument("--json", action="store_true")
    p_mp.add_argument("--no-verify-ledger", action="store_true")
    p_mp.set_defaults(func=cmd_merkle_prove)

    p_vp = sub.add_parser("verify-proof", help="Verify an RFC-6962 selective-disclosure Merkle receipt offline.")
    p_vp.add_argument("receipt", help="Path to merkle_receipt.json.")
    p_vp.add_argument("--root", default=None, help="Optional expected hex Merkle root to enforce.")
    p_vp.add_argument("--json", action="store_true")
    p_vp.set_defaults(func=cmd_verify_proof)

    p_watch = sub.add_parser("watch", help="Live-watch a LaTeX project & ledger, re-gating on every save.")
    p_watch.add_argument("manuscript", help="Root LaTeX file (.tex).")
    p_watch.add_argument("--ledger", required=True)
    p_watch.add_argument("--sourcemap", default=None)
    p_watch.add_argument("--bib", action="append", default=None)
    p_watch.add_argument("--d-min", type=int, default=1)
    p_watch.add_argument("--no-recursive", action="store_true")
    p_watch.add_argument("--no-structural", action="store_true")
    p_watch.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds (default: 1.0).")
    p_watch.add_argument("--once", action="store_true", help="Run one check and exit immediately.")
    p_watch.set_defaults(func=cmd_watch)

    p_mig = sub.add_parser("migrate", help="Rewrite hand-typed numerals in a draft into \\nb{k} macros.")
    p_mig.add_argument("manuscript", help="Existing hand-typed LaTeX draft (.tex).")
    p_mig.add_argument("--ledger", required=True)
    p_mig.add_argument("-o", "--output", default=None, help="Output migrated .tmpl.tex path.")
    p_mig.add_argument("--d-min", type=int, default=1)
    p_mig.add_argument("--skip-ambiguous", action="store_true", help="Leave ambiguous value collisions untouched.")
    p_mig.add_argument("--diff", action="store_true", help="Print unified diff.")
    p_mig.add_argument("--no-verify-ledger", action="store_true")
    p_mig.set_defaults(func=cmd_migrate)

    p_aud = sub.add_parser("audit-repo", help="Audit an entire multi-paper workspace directory (Stage I + II).")
    p_aud.add_argument("directory", help="Workspace directory containing paper subdirectories.")
    p_aud.add_argument("--d-min", type=int, default=1)
    p_aud.add_argument("--json", action="store_true")
    p_aud.set_defaults(func=cmd_audit_repo)

    p_tab = sub.add_parser("table", help="Generate a publication-ready booktabs LaTeX table from ledger keys.")
    p_tab.add_argument("--ledger", required=True)
    p_tab.add_argument("--prefix", default="", help="Namespace prefix for <prefix>/<row>/<col> keys.")
    p_tab.add_argument("--caption", default="Ledger-verified benchmark results.")
    p_tab.add_argument("--label", default="tab:results")
    p_tab.add_argument("--decimals", type=int, default=2)
    p_tab.add_argument("--pct-decimals", type=int, default=2)
    p_tab.add_argument("--no-bold-best", action="store_true")
    p_tab.add_argument("--ci", action="store_true", help="Include +/- 95% CI half-widths when present.")
    p_tab.add_argument("--macros", action="store_true", help="Emit \\nb{key} macros instead of expanded values.")
    p_tab.add_argument("-o", "--output", default=None)
    p_tab.add_argument("--no-verify-ledger", action="store_true")
    p_tab.set_defaults(func=cmd_table)

    p_ptab = sub.add_parser("provenance-table", help="Generate Appendix A provenance audit LaTeX table.")
    p_ptab.add_argument("--ledger", required=True)
    p_ptab.add_argument("--caption", default="Provenance of every reported number.")
    p_ptab.add_argument("--label", default="tab:provenance")
    p_ptab.add_argument("--decimals", type=int, default=4)
    p_ptab.add_argument("--no-hash", action="store_true")
    p_ptab.add_argument("-o", "--output", default=None)
    p_ptab.add_argument("--no-verify-ledger", action="store_true")
    p_ptab.set_defaults(func=cmd_provenance_table)

    p_att = sub.add_parser("attest", help="Create Boundary I cryptographic attestation bundle.")
    p_att.add_argument("--ledger", required=True)
    p_att.add_argument("--script", action="append", default=None, help="Experiment script(s) to hash.")
    p_att.add_argument("--data", action="append", default=None, help="Dataset/config file(s) to hash.")
    p_att.add_argument("--command-str", default="", help="Optional command line used to run the experiment.")
    p_att.add_argument("-o", "--output", default="attestation.json")
    p_att.set_defaults(func=cmd_attest)

    p_vatt = sub.add_parser("verify-attestation", help="Verify a Boundary I cryptographic attestation bundle.")
    p_vatt.add_argument("attestation", help="Path to attestation.json.")
    p_vatt.add_argument("--bundle-only", action="store_true", help="Verify bundle SHA-256 without reading local files.")
    p_vatt.add_argument("--json", action="store_true")
    p_vatt.set_defaults(func=cmd_verify_attestation)

    p_diff = sub.add_parser("diff-ledger", help="Compare two experiment ledgers with exact numeric deltas.")
    p_diff.add_argument("old_ledger")
    p_diff.add_argument("new_ledger")
    p_diff.add_argument("--format", default="text", choices=["text", "markdown", "json"])
    p_diff.add_argument("--no-verify-ledger", action="store_true")
    p_diff.set_defaults(func=cmd_diff_ledger)

    p_ver = sub.add_parser("verify-ledger", help="Verify cryptographic SHA-256 & derived-formula integrity of a ledger.")
    p_ver.add_argument("ledger")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=cmd_verify_ledger)

    p_demo = sub.add_parser("demo", help="Run the 60-second live anti-fabrication & rounding-drift demo.")
    p_demo.add_argument("--fast", action="store_true")
    p_demo.add_argument("--pace", type=float, default=1.2)
    p_demo.add_argument("--no-color", action="store_true")
    p_demo.set_defaults(func=cmd_demo)

    p_bench = sub.add_parser("benchmark", help="Run the 13-fault + 7-benign adversarial benchmark suite.")
    p_bench.add_argument("corpus")
    p_bench.add_argument("--seeds", type=int, default=3)
    p_bench.add_argument("--mode", default="reduced")
    p_bench.add_argument("--d-min", type=int, default=1)
    p_bench.add_argument("--provenance", default="SYNTH_GT")
    p_bench.add_argument("--output-ledger", default=None)
    p_bench.add_argument("--json", action="store_true")
    p_bench.set_defaults(func=cmd_benchmark)

    p_cmp = sub.add_parser("compare-baselines", help="Run 6-system v2 head-to-head benchmark (21 faults x 10 benign controls).")
    p_cmp.add_argument("corpus", help="Corpus directory (e.g. examples/extended_corpus).")
    p_cmp.add_argument("--d-min", type=int, default=1)
    p_cmp.add_argument("--svg-out", default=None, help="Optional directory for publication SVG figures.")
    p_cmp.add_argument("--json", action="store_true")
    p_cmp.set_defaults(func=cmd_compare_baselines)

    p_cmp3 = sub.add_parser("compare-v3", help="Run 8-system v3.0 head-to-head benchmark (30 faults x 12 benign controls).")
    p_cmp3.add_argument("corpus", help="Corpus directory (e.g. examples/v3_corpus).")
    p_cmp3.add_argument("--d-min", type=int, default=1)
    p_cmp3.add_argument("--svg-out", default=None, help="Optional directory for publication SVG figures.")
    p_cmp3.add_argument("--json", action="store_true")
    p_cmp3.set_defaults(func=cmd_compare_v3)

    p_cmp4 = sub.add_parser("compare-v4", help="Run 10-system v4.0 head-to-head benchmark (42 faults x 15 benign controls).")
    p_cmp4.add_argument("corpus", help="Corpus directory (e.g. examples/v3_corpus).")
    p_cmp4.add_argument("--d-min", type=int, default=1)
    p_cmp4.add_argument("--svg-out", default=None, help="Optional directory for publication SVG figures.")
    p_cmp4.add_argument("--json", action="store_true")
    p_cmp4.set_defaults(func=cmd_compare_v4)

    p_pre = sub.add_parser("preregister", help="Create a tamper-evident Boundary 0 cryptographic preregistration plan.")
    p_pre.add_argument("study_name", help="Study identifier (e.g. neurips2026_study).")
    p_pre.add_argument("--metrics", required=True, help="Comma-separated primary ledger keys to lock.")
    p_pre.add_argument("--baselines", default="", help="Comma-separated baseline ledger keys to lock.")
    p_pre.add_argument("--datasets", default="", help="Comma-separated required dataset prefixes.")
    p_pre.add_argument("--min-seeds", type=int, default=3, help="Minimum seeds K_min per primary metric (default: 3).")
    p_pre.add_argument("--hypothesis", action="append", default=None, help="Directional hypothesis 'ours:baseline[:higher_is_better|lower_is_better]'.")
    p_pre.add_argument("--alpha", type=float, default=0.05, help="Family-wise significance threshold (default: 0.05).")
    p_pre.add_argument("--script", default=None, help="Optional evaluation script path to SHA-256 commit.")
    p_pre.add_argument("-o", "--output", default="prereg.json", help="Output prereg.json path.")
    p_pre.add_argument("--json", action="store_true")
    p_pre.set_defaults(func=cmd_preregister)

    p_vpre = sub.add_parser("verify-prereg", help="Audit ledger, run_log.jsonl & manuscript against Boundary 0 prereg.json.")
    p_vpre.add_argument("prereg", help="Path to prereg.json.")
    p_vpre.add_argument("--ledger", required=True, help="Path to experiment ledger.json.")
    p_vpre.add_argument("--manuscript", default=None, help="Optional manuscript (.tex) to verify no omitted metrics.")
    p_vpre.add_argument("--run-log", default=None, help="Optional hash-chained run_log.jsonl for anti-cherry-picking.")
    p_vpre.add_argument("--d-min", type=int, default=1)
    p_vpre.add_argument("--no-verify-ledger", action="store_true")
    p_vpre.add_argument("--json", action="store_true")
    p_vpre.set_defaults(func=cmd_verify_prereg)

    p_for = sub.add_parser("forensics", help="Standalone zero-ledger forensic audit on ANY .tex, .md, or compiled .pdf paper.")
    p_for.add_argument("target", help="Path to .tex, .md, or .pdf manuscript (no ledger.json required!).")
    p_for.add_argument("--alpha", type=float, default=0.05, help="Significance threshold alpha (default: 0.05).")
    p_for.add_argument("--json", action="store_true")
    p_for.set_defaults(func=cmd_forensics)

    p_reb = sub.add_parser("check-rebuttal", help="Audit a companion rebuttal/appendix/slides file against primary ledger.")
    p_reb.add_argument("companion", help="Path to companion .md, .tex, .qmd, or .typ rebuttal/appendix.")
    p_reb.add_argument("--ledger", required=True, help="Path to primary paper ledger.json.")
    p_reb.add_argument("--tex", default=None, help="Optional primary paper .tex for table-vs-prose graph check.")
    p_reb.add_argument("--d-min", type=int, default=1)
    p_reb.add_argument("--no-verify-ledger", action="store_true")
    p_reb.add_argument("--json", action="store_true")
    p_reb.set_defaults(func=cmd_check_rebuttal)

    p_plt = sub.add_parser("plot", help="Render zero-dependency publication SVG figures from experiment results JSON.")
    p_plt.add_argument("results_json", help="Input experiment_results.json.")
    p_plt.add_argument("--out-dir", default="figures", help="Output directory for SVG figures.")
    p_plt.set_defaults(func=cmd_plot)

    p_perf = sub.add_parser("perf", help="Run LedgerMatcherIndex throughput micro-benchmark.")
    p_perf.add_argument("--keys", type=int, default=1000)
    p_perf.add_argument("--queries", type=int, default=400)
    p_perf.set_defaults(func=cmd_perf)

    p_v = sub.add_parser("version", help="Display NumberBank version and paper citation.")
    p_v.set_defaults(func=cmd_version)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
