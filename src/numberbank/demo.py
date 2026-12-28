"""60-Second Live Terminal Demo for NumberBank.

Demonstrates live in a single crisp terminal run how NumberBank catches:
  1. Clean ledger-backed manuscript        -> PASS (Ledger-Verified Badge)
  2. LLM-hallucinated percentage claim     -> BLOCKED (unbacked_literal)
  3. 1-ULP IEEE-754 rounding drift         -> BLOCKED (0.8084 truncated to 0.80 vs 0.81)
  4. Adjacent digit transposition in table -> BLOCKED (84.21% -> 82.41%)
  5. Stale abstract drift after re-run     -> BLOCKED (context-anchored span check)
  6. Meaning-preserving benign edits       -> PASS (0 false alarms on comments & layout!)
"""

from __future__ import annotations

import sys
import time
from typing import TextIO

from numberbank.compiler import NumberBankCompiler
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance

DEMO_TEMPLATE = r"""\documentclass[11pt]{article}
\usepackage{booktabs}
\begin{document}
\title{Evaluating Mechanised Scientific Integrity}
\author{Research Team}
\begin{abstract}
Our model achieves \nb[2]{metrics/accuracy} accuracy (\nbpct[2]{metrics/f1} macro-F1)
across \nb{dataset/n_samples} test examples, improving over the baseline by
\nb[2]{metrics/uplift} points \cite{pineau2021}.
\end{abstract}

\section{Results}\label{sec:results}
Table~\ref{tab:main} reports measurements recorded directly from the experiment ledger.
\begin{table}[htbp]
\centering
\caption{Main benchmark performance (exact ledger values).}\label{tab:main}
\begin{tabular}{p{3.2cm}cc}
\toprule
Model & Accuracy & Macro-F1 \\
\midrule
Baseline & \nb[2]{baseline/accuracy} & \nbpct[2]{baseline/f1} \\
Ours     & \nb[2]{metrics/accuracy}  & \nbpct[2]{metrics/f1} \\
\bottomrule
\end{tabular}
\end{table}
\begin{thebibliography}{1}
\bibitem{pineau2021} J. Pineau et al., Improving Reproducibility in ML Research, JMLR 2021.
\end{thebibliography}
\end{document}
"""


def _build_demo_ledger() -> Ledger:
    ledger = Ledger(name="demo_experiment_ledger")
    ledger.record(
        "metrics/accuracy",
        0.8084,
        Provenance.REAL_DATA,
        dtype=DType.FLOAT,
        ci_half_width=0.0042,
        description="Test accuracy (note: exact IEEE-754 round_even to 2dp is 0.81, NOT 0.80!)",
    )
    ledger.record(
        "metrics/f1",
        0.8421,
        Provenance.REAL_DATA,
        dtype=DType.PCT,
        ci_half_width=0.0031,
        description="Macro-F1 score (84.21%)",
    )
    ledger.record(
        "metrics/uplift",
        0.0642,
        Provenance.REAL_DATA,
        dtype=DType.FLOAT,
        description="Measured accuracy uplift over baseline (+0.0642)",
    )
    ledger.record(
        "baseline/accuracy",
        0.7442,
        Provenance.REAL_DATA,
        dtype=DType.FLOAT,
        description="Baseline test accuracy",
    )
    ledger.record(
        "baseline/f1",
        0.7815,
        Provenance.REAL_DATA,
        dtype=DType.PCT,
        description="Baseline macro-F1 (78.15%)",
    )
    ledger.record(
        "dataset/n_samples",
        10000,
        Provenance.REAL_DATA,
        dtype=DType.INT,
        description="Test evaluation split size",
    )
    return ledger


def run_demo(*, pace_seconds: float = 0.0, use_color: bool = True, stream: TextIO = sys.stdout) -> bool:
    """Run the 6-scene NumberBank live demonstration. Returns True if all 6 scenes behave as expected."""
    c_reset = "\033[0m" if use_color else ""
    c_bold = "\033[1m" if use_color else ""
    c_cyan = "\033[96m" if use_color else ""
    c_green = "\033[92m" if use_color else ""
    c_red = "\033[91m" if use_color else ""
    c_yellow = "\033[93m" if use_color else ""
    c_dim = "\033[2m" if use_color else ""

    def out(msg: str = "") -> None:
        print(msg, file=stream, flush=True)

    def pause(mult: float = 1.0) -> None:
        if pace_seconds > 0:
            time.sleep(pace_seconds * mult)

    ledger = _build_demo_ledger()
    compiler = NumberBankCompiler()
    compiled = compiler.compile_text(DEMO_TEMPLATE, ledger)
    clean_tex = compiled.compiled_source
    manifest = compiled.manifest
    gate = NumberBankGate()

    out(f"{c_bold}{c_cyan}==========================================================================={c_reset}")
    out(f"{c_bold}{c_cyan}  NumberBank — 60-Second Live Anti-Fabrication & Rounding-Drift Demo{c_reset}")
    out(f"{c_dim}  arXiv:2612.08443 | NeurIPS 2026 Workshop on AI-Native Academia{c_reset}")
    out(f"{c_bold}{c_cyan}==========================================================================={c_reset}")
    out(f"{c_dim}  Cryptographic Ledger SHA-256: {ledger.digest()[:24]}...  ({len(ledger)} REAL_DATA keys){c_reset}")
    out(f"{c_dim}  metrics/accuracy = 0.8084  |  metrics/f1 = 84.21%  |  n_samples = 10000{c_reset}")
    out()
    pause(0.8)

    scenes = [
        (
            "Scene 1/6 — Clean Ledger-Backed Manuscript (Pass 1 + Pass 2)",
            clean_tex,
            False,
            "Every numeral compiled from ledger.json via \\nb{key}.",
        ),
        (
            "Scene 2/6 — LLM Hallucinates Unbacked Metric in Abstract",
            clean_tex.replace(
                "points \\cite{pineau2021}.",
                "points and cuts latency by 23.7\\% \\cite{pineau2021}.",
            ),
            True,
            "An AI writing assistant appends 'cuts latency by 23.7%' (never measured!).",
        ),
        (
            "Scene 3/6 — Silent 1-ULP IEEE-754 Rounding Drift (0.8084 -> 0.80)",
            clean_tex.replace("0.81 accuracy", "0.80 accuracy", 1),
            True,
            "Author truncates 0.8084 to 0.80 in prose while Table 1 rounds to 0.81.",
        ),
        (
            "Scene 4/6 — Table Digit Transposition (84.21% -> 82.41%)",
            clean_tex.replace(r"84.21\% \\", r"82.41\% \\", 1),
            True,
            "Two middle digits swapped while manually formatting Table 1.",
        ),
        (
            "Scene 5/6 — Stale / Value-Collision Substitution in Bound Span",
            clean_tex.replace("Ours     & 0.81", "Ours     & 0.74", 1),
            True,
            "Even though 0.74 exists in ledger (baseline/accuracy), Pass 1 span binding catches it!",
        ),
        (
            "Scene 6/6 — Benign Edits (Comments w/ Numbers + Layout Width + Italics)",
            clean_tex.replace(
                r"\begin{tabular}{p{3.2cm}cc}",
                "% Draft note: test 99.99% and 424242 on next GPU run\n\\vspace{6pt}\n\\begin{tabular}{p{3.8cm}cc}",
            ).replace("reports measurements", r"\emph{reports measurements}"),
            False,
            "Added % comment with fake numbers, changed p{3.2cm}->p{3.8cm}, added \\vspace{6pt} & \\emph{}.",
        ),
    ]

    all_ok = True
    for title, tex, expected_blocks, desc in scenes:
        t0 = time.perf_counter()
        rep = gate.check_text(tex, ledger, manuscript_path="paper.tex", manifest=manifest)
        ms = (time.perf_counter() - t0) * 1000.0
        matched_expectation = rep.blocks == expected_blocks
        all_ok = all_ok and matched_expectation

        out(f"{c_bold}{title}{c_reset}")
        out(f"  {c_dim}{desc}{c_reset}")
        if rep.passed:
            badge = rep.badge()
            out(
                f"  {c_green}{c_bold}[PASS]{c_reset} {c_green}{rep.numerals_gated}/{rep.numerals_gated} numerals verified "
                f"| 0 untraced | 0 structural faults ({ms:.1f} ms){c_reset}"
            )
            out(f"  {c_dim}Tier-2 Badge: {badge.to_dict()['message']} (cert={badge.certificate_sha256[:12]}...){c_reset}")
        else:
            out(
                f"  {c_red}{c_bold}[BLOCKED]{c_reset} {c_red}untraced={rep.untraced_count}, "
                f"structural={rep.structural_fault_count} ({ms:.1f} ms) — build aborted!{c_reset}"
            )
            for u in rep.untraced:
                out(
                    f"    {c_yellow}-> line {u.line}:{u.column} [{u.diagnosis.category}] "
                    f"literal={u.raw!r}{c_reset}"
                )
                out(f"       {u.diagnosis.detail}")
            for sf in rep.structural_faults:
                out(f"    {c_yellow}-> line {sf.line}:{sf.column} [{sf.fault_type}] {sf.message}{c_reset}")
        out()
        pause(1.0)

    status_banner = (
        f"{c_green}{c_bold}ALL 6 SCENES VERIFIED — 4/4 ADVERSARIAL FAULTS BLOCKED, 0/2 FALSE ALARMS.{c_reset}"
        if all_ok
        else f"{c_red}{c_bold}DEMO ASSERTION FAILED.{c_reset}"
    )
    out(status_banner)
    return all_ok
