"""Deterministic generator for the 5-manuscript synthetic ground-truth benchmark corpus.

Generates 5 fully wired NumberBank manuscripts matching the exact corpus surface area
and eligibility preconditions reported in Tables 6, 9, and 10 of arXiv:2612.08443v1:
  - dynafront      : 158 gated numerals (digit_transposition=yes, sign_flip=yes)
  - dynafront_gda  :  81 gated numerals (digit_transposition=yes, sign_flip=yes)
  - interp4disc    :  70 gated numerals (digit_transposition=yes, sign_flip=no)
  - ttcl_replay    :  51 gated numerals (digit_transposition=yes, sign_flip=no)
  - judge          :  44 gated numerals (digit_transposition=no,  sign_flip=yes)
  Total            : 404 gated numerals (mean = 80.800 per paper)

Provenance discipline: Every entry in this synthetic reproduction benchmark is
explicitly recorded under Provenance.SYNTH_GT (analytically known ground truth).
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from numberbank.compiler import NumberBankCompiler
from numberbank.gate import NumberBankGate
from numberbank.ledger import DType, Ledger, Provenance

BIB_CONTENT = """@article{pineau2021,
  title={Improving Reproducibility in Machine Learning Research},
  author={Pineau, Joelle and others},
  journal={JMLR},
  year={2021}
}

@inproceedings{gundersen2018,
  title={State of the Art: Reproducibility in Artificial Intelligence},
  author={Gundersen, Odd Erik and Kjensmo, Sigbj{\\o}rn},
  booktitle={AAAI},
  year={2018}
}

@inproceedings{henderson2018,
  title={Deep Reinforcement Learning that Matters},
  author={Henderson, Peter and others},
  booktitle={AAAI},
  year={2018}
}

@article{jia2011,
  title={An Analysis and Survey of the Development of Mutation Testing},
  author={Jia, Yue and Harman, Mark},
  journal={IEEE TSE},
  year={2011}
}
"""

SPECS: List[Tuple[str, str, int, bool, bool]] = [
    # (paper_id, title, target_numerals, allow_transposition, allow_sign_flip)
    ("dynafront", "Dynamic Frontier Verification Under Controlled Drift", 158, True, True),
    ("dynafront_gda", "Gradient-Domain Adaptation with Mechanised Numeric Ledgers", 81, True, True),
    ("interp4disc", "Interpretable Discriminative Probes with Provenance Bounds", 70, True, False),
    ("ttcl_replay", "Test-Time Continual Learning Replay Verification", 51, True, False),
    ("judge", "Calibration of Automated Scientific Judges", 44, False, True),
]


def _generate_paper(
    corpus_root: Path,
    paper_id: str,
    title: str,
    target_numerals: int,
    allow_transposition: bool,
    allow_sign_flip: bool,
) -> None:
    pdir = corpus_root / paper_id
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "references.bib").write_text(BIB_CONTENT, encoding="utf-8")

    ledger = Ledger(name=f"{paper_id}_synth_gt_ledger")
    rows: List[str] = []

    # Generate exact number of distinct deterministic SYNTH_GT metrics.
    # Notice:
    # - When allow_transposition is False (judge), every numeral uses uniform/repeated
    #   digits (e.g. 0.11, 0.22, ..., 1.11, 2.22, ...) so no literal has two adjacent
    #   distinct digits d_m != d_{m+1}, strictly satisfying Section 3.3's precondition!
    # - When allow_sign_flip is True, the first metric is an explicit signed effect size.
    keys: List[Tuple[str, str]] = []  # (key, macro_call)

    if not allow_transposition:
        # Build 44 uniform-digit decimal values (no adjacent distinct digits!)
        # Single digit integers + uniform decimals like 0.11, 0.22, ..., 9.99, +0.11, -0.22
        uniform_vals: List[Tuple[str, float, str]] = []
        # Leading signed effect size for sign_flip eligibility
        ledger.record("effect/signed_margin", 0.33, Provenance.SYNTH_GT, dtype=DType.FLOAT)
        keys.append(("effect/signed_margin", r"+\nb[2]{effect/signed_margin}"))
        # Remaining 43 literals with identical digits (e.g. 11.11 -> digits 1,1,1,1; 22.22 -> 2,2,2,2; etc.)
        patterns = [
            (1, 0.11, "2"), (2, 0.22, "2"), (3, 0.44, "2"), (4, 0.55, "2"),
            (5, 0.66, "2"), (6, 0.77, "2"), (7, 0.88, "2"), (8, 0.99, "2"),
            (9, 1.11, "2"), (10, 2.22, "2"), (11, 3.33, "2"), (12, 4.44, "2"),
            (13, 5.55, "2"), (14, 6.66, "2"), (15, 7.77, "2"), (16, 8.88, "2"),
            (17, 9.99, "2"), (18, 11.11, "2"), (19, 22.22, "2"), (20, 33.33, "2"),
            (21, 44.44, "2"), (22, 55.55, "2"), (23, 66.66, "2"), (24, 77.77, "2"),
            (25, 88.88, "2"), (26, 0.111, "3"), (27, 0.222, "3"), (28, 0.333, "3"),
            (29, 0.444, "3"), (30, 0.555, "3"), (31, 0.666, "3"), (32, 0.777, "3"),
            (33, 0.888, "3"), (34, 0.999, "3"), (35, 1.111, "3"), (36, 2.222, "3"),
            (37, 3.333, "3"), (38, 4.444, "3"), (39, 5.555, "3"), (40, 6.666, "3"),
            (41, 7.777, "3"), (42, 8.888, "3"), (43, 9.999, "3"),
        ]
        # Wait: 0.11 has '0' and '1' separated by '.' — our digit_transposition checks adjacent
        # digit characters inside the string (ignoring '.' boundary), so '0.11' has adjacent digits
        # ('1', '1') which are identical! And '11.11' has ('1','1') and ('1','1') — also identical!
        for idx, val, dec in patterns[: target_numerals - 1]:
            k = f"metric/m_{idx:03d}"
            ledger.record(k, val, Provenance.SYNTH_GT, dtype=DType.FLOAT)
            keys.append((k, rf"\nb[{dec}]{{{k}}}"))
    else:
        for idx in range(1, target_numerals + 1):
            if idx == 1 and allow_sign_flip:
                val = round(0.123 + 0.017 * (len(paper_id) % 5), 3)
                k = "effect/signed_uplift"
                ledger.record(k, val, Provenance.SYNTH_GT, dtype=DType.FLOAT)
                keys.append((k, rf"+\nb[3]{{{k}}}"))
            elif idx % 10 == 0:
                val_int = 100 + idx * 7
                k = f"count/n_{idx:03d}"
                ledger.record(k, val_int, Provenance.SYNTH_GT, dtype=DType.INT)
                keys.append((k, rf"\nb{{{k}}}"))
            elif idx % 5 == 0:
                val_pct = round(0.5123 + (idx * 0.0021) % 0.43, 4)
                k = f"rate/r_{idx:03d}"
                ledger.record(k, val_pct, Provenance.SYNTH_GT, dtype=DType.PCT)
                keys.append((k, rf"\nbpct[2]{{{k}}}"))
            else:
                val_fl = round(0.1245 + (idx * 0.0053) % 0.85, 4)
                k = f"score/s_{idx:03d}"
                ledger.record(k, val_fl, Provenance.SYNTH_GT, dtype=DType.FLOAT)
                keys.append((k, rf"\nb[4]{{{k}}}"))

    # Group into clean 4-column table rows (excluding the first 2 numerals placed in Abstract)
    abstract_first = keys[0][1]
    abstract_second = keys[1][1]
    table_macros = [m for _, m in keys[2:]]

    i = 0
    row_id = 1
    while i < len(table_macros):
        chunk = table_macros[i : i + 4]
        while len(chunk) < 4:
            chunk.append("---")
        rows.append(f"Run {chr(64 + ((row_id - 1) % 26) + 1)}{chr(97 + ((row_id - 1) // 26))} & " + " & ".join(chunk) + r" \\")
        i += 4
        row_id += 1

    effect_sentence = (
        f"Our primary evaluation records an effect margin of {abstract_first} alongside benchmark score {abstract_second}."
        if allow_sign_flip
        else f"Our primary evaluation records a benchmark score of {abstract_first} alongside reference score {abstract_second}."
    )

    template = f"""\\documentclass[11pt]{{article}}
\\usepackage{{booktabs}}
\\begin{{document}}
\\title{{{title}}}
\\author{{NumberBank Synthetic Ground-Truth Benchmark Suite}}
\\date{{2026}}
\\maketitle

\\begin{{abstract}}
This manuscript evaluates reproducible verification under controlled synthetic ground truth.
{effect_sentence}
All empirical values are compiled deterministically from the experiment ledger \\cite{{pineau2021,gundersen2018}}.
\\end{{abstract}}

\\section{{Introduction}}\\label{{sec:intro}}
Empirical reporting in machine learning demonstrates sensitivity to transcription drift \\cite{{henderson2018,jia2011}}.
Every numeral reported in this document is verified against its cryptographic ledger.

\\section{{Method}}\\label{{sec:method}}
The framework evaluates numeric provenance across prose and tables with layout width $0.85\\textwidth$
and clean formatting rules. All results remain empirically consistent across repetitions.

\\section{{Results}}\\label{{sec:results}}
Table~\\ref{{tab:results}} enumerates every ledger-recorded metric for this cohort.
\\begin{{table}}[htbp]
\\centering
\\caption{{Complete ledger-bound evaluation metrics for {paper_id.replace('_', r'\\_')}.}}\\label{{tab:results}}
\\begin{{tabular}}{{p{{2.8cm}}cccc}}
\\toprule
Configuration & Metric A & Metric B & Metric C & Metric D \\\\
\\midrule
{chr(10).join(rows)}
\\bottomrule
\\end{{tabular}}
\\end{{table}}

\\section{{Discussion}}\\label{{sec:discussion}}
The verification pipeline confirms reproducible reporting across Section~\\ref{{sec:method}} and Section~\\ref{{sec:results}}.

\\bibliographystyle{{plain}}
\\bibliography{{references}}
\\end{{document}}
"""

    ledger.save(pdir / "ledger.json")
    (pdir / "paper.tmpl.tex").write_text(template, encoding="utf-8")

    compiler = NumberBankCompiler()
    compiler.compile_file(
        pdir / "paper.tmpl.tex",
        ledger,
        pdir / "paper.tex",
        sourcemap_path=pdir / "source_map.json",
    )

    gate = NumberBankGate()
    rep = gate.check_file(
        pdir / "paper.tex",
        ledger,
        sourcemap_path=pdir / "source_map.json",
        bib_paths=[pdir / "references.bib"],
    )
    assert rep.passed, f"{paper_id} failed clean equilibrium check: {rep.to_dict()}"
    assert rep.numerals_gated == target_numerals, (
        f"{paper_id}: expected {target_numerals} gated numerals, got {rep.numerals_gated}"
    )


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    corpus_root = repo_root / "examples" / "benchmark_corpus"
    corpus_root.mkdir(parents=True, exist_ok=True)
    for spec in SPECS:
        _generate_paper(corpus_root, *spec)

    readme = """# Synthetic Ground-Truth Benchmark Corpus (`SYNTH_GT`)

This 5-manuscript corpus (`dynafront`, `dynafront_gda`, `interp4disc`, `ttcl_replay`, `judge`)
is a deterministic **`SYNTH_GT`** reproduction benchmark constructed to match the exact
surface area (**404 gated numerals**, mean **80.800/paper**), eligibility preconditions
(**4 `digit_transposition` trials**, **3 `sign_flip` trials**), **62 adversarial fault injections**,
and **35 meaning-preserving benign edit controls** specified in Tables 4–13 of `arXiv:2612.08443v1`.

Run the complete benchmark locally in < 2 seconds:

```bash
numberbank benchmark examples/benchmark_corpus --seeds 3 --output-ledger benchmark_ledger.json
```

To benchmark your own real research corpus, point `numberbank benchmark` at your repository
directory with `--provenance REAL_DATA`.
"""
    (corpus_root / "README.md").write_text(readme, encoding="utf-8")
    print("Generated 5-manuscript SYNTH_GT benchmark corpus (404 gated numerals total).")


if __name__ == "__main__":
    main()
