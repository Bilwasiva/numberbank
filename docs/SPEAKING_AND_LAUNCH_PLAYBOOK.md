# Real, No-Fee Speaking Platforms & Organic Launch Playbook

Zero pay-to-play conferences. Every venue below is peer-selected, zero-fee, and carries genuine research or engineering credibility.

---

## 1. University AI/ML & Data Science Seminar Series (Live 60-Second Demo Pitch)

| Seminar Series | Institution / Organizer | URL | Why It Fits |
| :--- | :--- | :--- | :--- |
| **OSU TDAI & CSE Colloquium** | The Ohio State University (home institution launch) | `https://tdai.osu.edu/` | Fastest path to a recorded university talk + OSU faculty/PhD lab adopters. |
| **Stanford MLSys Seminar Series** | Stanford University (weekly YouTube livestream + podcast) | `https://mlsys.stanford.edu/` | Reaches tens of thousands of ML systems researchers & engineers globally. |
| **Columbia DSI ML & AI Seminar** | Columbia University Data Science Institute | `https://datascience.columbia.edu/centers/foundations-of-data-science/machine-learning-and-ai-seminar-series` | Strong focus on foundations, rigorous evaluation, and AI reliability. |
| **Vanderbilt ML Seminar Series** | Vanderbilt University (open Zoom Mondays 12:15 PM CT) | `https://vanderbiltml.github.io/` | Public virtual format; easy zero-travel scheduling with live screen-share demo. |
| **Princeton AI / ML Reproducibility Community** | Princeton Lab for AI / MLRC Organizers | `https://reproml.org/` | Direct audience of ML reproducibility leaders and NeurIPS MLRC track chairs. |
| **MCML Reproducibility & Scientific Computing Series** | Munich Center for Machine Learning | `https://mcml.ai/` | Explicitly focuses on coding agents, CI/CD, and reproducible manuscripts! |
| **GESIS Computational Social Science Seminar** | GESIS Leibniz Institute | `https://www.gesis.org/en/research/projects-and-exchange/conferences/computational-social-science-events/css-seminar` | Strong metascience & empirical reproducibility audience. |
| **Trillion Parameter Consortium (TPC) Seminar** | TPC AI-for-Science Community | `https://tpc.dev/tpc-seminar-series/` | Scientific AI builders working on large-scale automated research pipelines. |

---

## 2. Meta-Science, Reproducibility & Technical ML Podcasts (No-Fee)

| Show | Host / Focus | URL | Best Pitch Angle |
| :--- | :--- | :--- | :--- |
| **The TWIML AI Podcast** | Sam Charrington — deep technical ML systems & tools | `https://twimlai.com/` | Walk through the two-pass LaTeX AST + IEEE-754 rounding gate architecture and how it catches LLM hallucinations in 2 ms. |
| **ReproducibiliTea Podcast** | Open-science & reproducibility researchers | `https://reproducibilitea.org/` | Turning reproducibility from checklists into build-blocking compiler gates + why reporting a 2/3 predicate split proves honesty. |
| **Preprints in Motion** | Dr. Jonny Coates — preprints & scholarly publishing | `https://preprintsinmotion.com/` | How `arXiv:2612.08443` gates itself and how Tier-2 cryptographic Reviewer Audit Badges can upgrade peer review. |
| **Open Science Talk** | Per Pippin Aspaas & Erik Lieungh (UiT) | `https://septentrio.uit.no/index.php/OSTalk` | Open-source research tooling for verifiable, AI-assisted scientific publishing. |
| **Road to Open Science (R2OS)** | Utrecht University Open Science Community | `https://www.uu.nl/en/research/open-science` | Practical lab workflow: Overleaf + GitHub Actions blocking unbacked metrics before submission. |
| **DataFramed** | DataCamp practitioner ML/AI podcast & monthly webinars | `https://www.datacamp.com/podcast` | Concrete engineering lessons from building a zero-dependency AST validator & GitHub Action for research teams. |

---

## 3. Ready-to-Send Email Pitch Templates

> **Sending Policy:** Review and personalize each recipient's name and recent talk/episode before sending. Never blast generic mass emails.

### Template A — University AI/ML Seminar Organizer

**Subject:** Seminar Talk + Live Demo Pitch: Compiler-Level Anti-Fabrication Gates for AI-Assisted Papers (NeurIPS '26 Workshop)

Hi [Organizer Name],

I'm Bilwasiva Basu Mallick (The Ohio State University). At the **NeurIPS 2026 Workshop on AI-Native Academia**, I presented **NumberBank** ([arXiv:2612.08443](https://arxiv.org/abs/2612.08443)), a build-blocking LaTeX AST validator that requires every empirical numeral in a research paper to trace deterministically to a cryptographic experiment ledger under exact IEEE-754 round-half-to-even semantics.

We just released the open-source CLI, Overleaf macro exporter, and drop-in GitHub Action (`https://github.com/Bilwasiva/numberbank`). In controlled adversarial testing across 13 fault classes and 7 benign edit controls, it catches **62/62 injected numeric and structural defects** (vs. **0/32 numeric faults** caught by standard LaTeX compilers, Fisher $p = 1.09 \times 10^{-18}$) with **0/35 false alarms** on layout, comment, and prose edits.

I would love to offer a **45-minute technical seminar talk (plus a live 60-second demo breaking and fixing a paper in real time)** for [Seminar Name] during Spring 2027 — in person or remotely, at zero cost. Students and faculty leave with a 6-line GitHub Action they can drop into their next NeurIPS/ICML Overleaf repo immediately.

Happy to share a short talk abstract and slide outline if this fits your upcoming schedule.

Best regards,
Bilwasiva Basu Mallick
Fisher College of Business, The Ohio State University
Paper: https://arxiv.org/abs/2612.08443
Code: https://github.com/Bilwasiva/numberbank

---

### Template B — Meta-Science / Reproducibility / Technical ML Podcast Host

**Subject:** Guest Pitch: Treating Paper Numbers Like Type-Checked Code (NeurIPS '26 + Open-Source Tool)

Hi [Host Name],

I've been following [Podcast Name] — especially your recent episodes on [specific episode/topic].

When researchers use LLMs to draft or polish LaTeX papers, checklists can't catch a hallucinated `+2.4%` gain or a silent 1-ULP rounding mismatch (`0.8084` truncated to `0.80` in the abstract while rounded to `0.81` in Table 1).

At the **NeurIPS 2026 Workshop on AI-Native Academia**, I published **NumberBank** ([arXiv:2612.08443](https://arxiv.org/abs/2612.08443)) and just open-sourced the zero-dependency CLI + Overleaf + GitHub Action (`https://github.com/Bilwasiva/numberbank`):
- **100% detection (62/62)** across 13 fault classes (fabricated numbers, 1-ULP rounding drift, digit transpositions, sign flips, broken refs) vs. **0/32** numeric detection for standard LaTeX compilers ($p = 1.09 \times 10^{-18}$).
- **0% false alarms (0/35)** on meaning-preserving prose, comment, and layout edits.
- **Self-referential honesty:** Because the paper gates itself, one of its 3 pre-registered predicates evaluated to `false` at clean equilibrium — and the build pipeline refused to let us hide the 2/3 split.

If this would be a strong fit for your listeners, I'd love to join an episode to unpack the formal AST architecture, Boundary I vs. Boundary II threat model, and how conferences can issue cryptographic *Ledger-Verified Numerals* badges.

Warmly,
Bilwasiva Basu Mallick
https://arxiv.org/abs/2612.08443 | https://github.com/Bilwasiva/numberbank

---

### Template C — Applied-AI Engineering Meetups & Lab Reading Groups

**Subject:** Lightning Talk + 60-Second Live Demo: Blocking Hallucinated Metrics in CI with NumberBank

Hi [Organizer Name],

Would your community enjoy a fast, practical **15–25 minute engineering demo** on using CI/CD compiler gates to stop LLM-hallucinated metrics and silent rounding drift in technical reports and ML papers?

I'll show live in 60 seconds how **NumberBank** (`pip install` / 6-line GitHub Action, zero dependencies) parses a LaTeX AST in ~2 ms, catches an injected `+23.7%` claim, catches `0.8084` truncated to `0.80` instead of IEEE-754 `0.81`, catches table digit transpositions, and stays completely quiet on `%` comments and layout tweaks.

Repo: https://github.com/Bilwasiva/numberbank
NeurIPS '26 Workshop Paper: https://arxiv.org/abs/2612.08443

Let me know if you have an upcoming lightning-talk or meetup slot!

Best,
Bilwasiva Basu Mallick

---

## 4. Organic Open-Source Launch Pack (Publish Immediately After GitHub Push)

### Show HN (Hacker News)
- **Title:** `Show HN: NumberBank – A build-blocking compiler gate that catches fabricated numbers in LaTeX papers`
- **URL:** `https://github.com/Bilwasiva/numberbank`
- **First Comment:**
  > Hi HN! I'm Bilwasiva, author of the NeurIPS 2026 Workshop paper *Mechanised Integrity Gates for Machine-Generated Papers* (arXiv:2612.08443).
  >
  > Problem: When LLMs (or tired PhD students at 3 AM before a deadline) edit a `.tex` draft, `pdflatex` and `chktex` catch missing braces (`30/30`), but they catch `0/32` fabricated metrics, stale abstract numbers, or silent 1-ULP rounding errors (e.g., `0.8084` truncated to `0.80` in prose while rounded to `0.81` in a table).
  >
  > Solution: NumberBank is a zero-dependency Python CLI + Overleaf macro exporter + composite GitHub Action that enforces two passes:
  > 1. **Pass 1:** Record measurements into a SHA-256 tamper-evident `ledger.json` (strictly tagged `REAL_DATA`, `SYNTH_GT`, or `SIMULATED`) and bind them via `\nb{key}` with a compile-time Source-Map Manifest.
  > 2. **Pass 2:** Parse the full LaTeX AST, partition structural tokens (`C_struct`: comments, `0.85\textwidth`, `\cite`, `p{3.2cm}`) from empirical tokens (`C_emp`), and verify every numeral via exact `decimal.Decimal` IEEE-754 round-half-to-even.
  >
  > You can run a 60-second live demo locally (`numberbank demo`) or run the 13-fault + 7-benign mutation benchmark (`numberbank benchmark examples/benchmark_corpus`) in < 2 seconds. Would love feedback on edge cases in your own LaTeX/Overleaf setups!

### X / Twitter Launch Thread (Attach 60-Second Screen Recording of `numberbank_live_demo.html` or `numberbank demo`)
1. `pdflatex` catches missing braces. It catches **0%** of LLM-hallucinated metrics, stale abstract numbers, or silent 1-ULP rounding drift (`0.8084` → `0.80` vs `0.81`). So we built **NumberBank** — a build-blocking compiler gate for LaTeX & Overleaf papers (NeurIPS '26 Workshop). Here it is catching 4 faults live in 60 seconds 👇 [VIDEO]
2. How it works: Your training script writes a SHA-256 `ledger.json` (with mandatory `REAL_DATA` / `SYNTH_GT` / `SIMULATED` provenance). In LaTeX/Overleaf you write `\nb{metrics/accuracy}`. Then Pass 2 parses the full LaTeX AST and blocks compilation if *any* empirical number doesn't match the ledger under exact IEEE-754 round-half-to-even.
3. Tested across 13 adversarial fault classes & 7 benign edit controls (`arXiv:2612.08443`):
   - **62/62** injected faults blocked (`100%`)
   - **+100% uplift** over LaTeX compilers on numeric faults (`32/32` vs `0/32`, Fisher $p = 1.09 \times 10^{-18}$)
   - **0/35** false alarms on comments with fake numbers, layout widths, or prose edits
4. Zero runtime dependencies. Drop 6 lines into `.github/workflows/numberbank.yml` (works with Overleaf GitHub Sync!) to annotate PRs and issue a cryptographic *Ledger-Verified Numerals* badge. Repo + 60s demo: `https://github.com/Bilwasiva/numberbank` | Paper: `https://arxiv.org/abs/2612.08443`

### LinkedIn Launch Post
> Excited to open-source **NumberBank** — the build-blocking anti-fabrication & IEEE-754 rounding validator from our **NeurIPS 2026 Workshop on AI-Native Academia** paper (`arXiv:2612.08443`).
>
> As AI coding and writing assistants become standard across ML labs, normative checklists cannot stop an LLM (or a rushed camera-ready edit) from hallucinating a metric, leaving a stale number in an abstract after a re-run, or silently truncating `0.8084` to `0.80` instead of rounding to `0.81`.
>
> **NumberBank treats every empirical number in a LaTeX/Overleaf paper like a type-checked symbol:**
> - **Zero-dependency Python CLI** (`numberbank demo` shows 4 live catches + 0 false alarms in 60 seconds)
> - **Drop-in GitHub Action** (`Bilwasiva/numberbank@v1`) with inline PR annotations, SARIF output, and cryptographic *Ledger-Verified Numerals* badges
> - **Overleaf-native workflow** via auto-generated `numberbank_macros.tex`
> - **62/62 adversarial faults blocked**, **0/35 false alarms** on benign layout/comment/prose edits (Fisher $p = 1.09 \times 10^{-18}$ vs. standard LaTeX compilers)
>
> Try it on your next ICML / NeurIPS / ACL paper: https://github.com/Bilwasiva/numberbank
> Full paper: https://arxiv.org/abs/2612.08443
