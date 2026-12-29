"""NumberBank v2.0: Mechanised Integrity Gates Across Scientific Authoring Pipelines.

Implements the formal two-pass AST anti-fabrication validator, cryptographic
measurement ledger with derived-metric expressions and hash chain, exact IEEE-754
canonical rounding gate with strict ± CI key binding, Boundary I attestation,
Boundary II adversarial security gate (zero-width, Unicode homoglyphs, macro
hijacks), multi-format adapters (LaTeX/siunitx, Markdown/Quarto, Jupyter, Typst),
zero-dependency publication SVG plots, and 6-system head-to-head benchmark suite.

Reference:
    Bilwasiva Basu Mallick (2026). "Mechanised Integrity Gates for
    Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught."
    NeurIPS 2026 Workshop on AI-Native Academia (arXiv:2612.08443).
"""

from numberbank.ast_lexer import ContextKind, LatexASTLexer, NumericOccurrence
from numberbank.attestation import (
    AttestationVerification,
    EntryDiff,
    LedgerDiff,
    create_attestation,
    diff_ledgers,
    verify_attestation,
)
from numberbank.baselines import (
    BASELINE_META,
    V2_BENIGN_OPERATORS,
    V2_FAULT_OPERATORS,
    BaselineScore,
    HeadToHeadReport,
    check_literate_forward_only,
    check_naive_regex_gate,
    check_posthoc_statcheck_grim,
    run_head_to_head_suite,
)
from numberbank.benchmark import (
    BENIGN_OPERATORS,
    FAULT_OPERATORS,
    BenchmarkHarness,
    BenchmarkSummary,
)
from numberbank.compiler import (
    CompilationError,
    CompilationResult,
    ManifestBinding,
    NumberBankCompiler,
    SourceMapManifest,
)
from numberbank.config import NumberBankConfig, load_config
from numberbank.expressions import (
    DerivedEvaluation,
    DerivedExpressionError,
    evaluate_derived_expression,
    verify_derived_entries,
)
from numberbank.formats import (
    MarkdownASTLexer,
    TypstASTLexer,
    compile_markdown_template,
    gate_jupyter_notebook,
    gate_markdown_text,
    gate_multiformat_file,
    gate_typst_text,
)
from numberbank.gate import AuditBadge, GateReport, NumberBankGate, UntracedDiagnostic
from numberbank.importers import import_csv_metrics, import_json_metrics, record_dict
from numberbank.ledger import (
    DType,
    DuplicateKeyError,
    EnvironmentIsolationError,
    IntegrityReport,
    Ledger,
    LedgerEntry,
    LedgerIntegrityError,
    Provenance,
    ProvenanceViolationError,
)
from numberbank.matcher import (
    LedgerMatcherIndex,
    MatchResult,
    ParsedNumericToken,
    diagnose_untraced_token,
    match_ci_to_entry,
    match_literal_to_entry,
    parse_numeric_token,
    round_half_to_even,
)
from numberbank.migrate import (
    MigrationIssue,
    MigrationReplacement,
    MigrationResult,
    RepoAuditReport,
    RepoPaperAudit,
    audit_repository,
    migrate_manuscript,
)
from numberbank.plots import (
    render_baseline_comparison_svg,
    render_fault_heatmap_svg,
    render_scaling_curve_svg,
)
from numberbank.project import (
    MultiFileGateReport,
    ProjectGraph,
    discover_project_files,
    gate_project,
)
from numberbank.security import (
    SecurityFault,
    compute_ledger_hash_chain,
    normalize_unicode_numerals,
    scan_security_faults,
)
from numberbank.stats import (
    BinomialCI,
    clopper_pearson_ci,
    fishers_exact_two_sided,
    mcnemar_test,
    newcombe_wilson_diff_ci,
    seed_ci_half_width,
)
from numberbank.structural import StructuralFault, StructuralValidator
from numberbank.tables import generate_booktabs_table, generate_provenance_table

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "Provenance",
    "DType",
    "LedgerEntry",
    "Ledger",
    "IntegrityReport",
    "ProvenanceViolationError",
    "LedgerIntegrityError",
    "DuplicateKeyError",
    "EnvironmentIsolationError",
    "DerivedEvaluation",
    "DerivedExpressionError",
    "evaluate_derived_expression",
    "verify_derived_entries",
    "SecurityFault",
    "scan_security_faults",
    "normalize_unicode_numerals",
    "compute_ledger_hash_chain",
    "ParsedNumericToken",
    "MatchResult",
    "LedgerMatcherIndex",
    "parse_numeric_token",
    "round_half_to_even",
    "match_literal_to_entry",
    "match_ci_to_entry",
    "diagnose_untraced_token",
    "ContextKind",
    "NumericOccurrence",
    "LatexASTLexer",
    "MarkdownASTLexer",
    "TypstASTLexer",
    "compile_markdown_template",
    "gate_markdown_text",
    "gate_jupyter_notebook",
    "gate_typst_text",
    "gate_multiformat_file",
    "StructuralFault",
    "StructuralValidator",
    "ManifestBinding",
    "SourceMapManifest",
    "CompilationResult",
    "CompilationError",
    "NumberBankCompiler",
    "UntracedDiagnostic",
    "AuditBadge",
    "GateReport",
    "NumberBankGate",
    "ProjectGraph",
    "MultiFileGateReport",
    "discover_project_files",
    "gate_project",
    "NumberBankConfig",
    "load_config",
    "MigrationIssue",
    "MigrationReplacement",
    "MigrationResult",
    "RepoPaperAudit",
    "RepoAuditReport",
    "migrate_manuscript",
    "audit_repository",
    "generate_booktabs_table",
    "generate_provenance_table",
    "import_csv_metrics",
    "import_json_metrics",
    "record_dict",
    "AttestationVerification",
    "EntryDiff",
    "LedgerDiff",
    "create_attestation",
    "verify_attestation",
    "diff_ledgers",
    "render_baseline_comparison_svg",
    "render_scaling_curve_svg",
    "render_fault_heatmap_svg",
    "BinomialCI",
    "clopper_pearson_ci",
    "fishers_exact_two_sided",
    "mcnemar_test",
    "newcombe_wilson_diff_ci",
    "seed_ci_half_width",
    "FAULT_OPERATORS",
    "BENIGN_OPERATORS",
    "BenchmarkHarness",
    "BenchmarkSummary",
    "BASELINE_META",
    "V2_FAULT_OPERATORS",
    "V2_BENIGN_OPERATORS",
    "BaselineScore",
    "HeadToHeadReport",
    "check_posthoc_statcheck_grim",
    "check_naive_regex_gate",
    "check_literate_forward_only",
    "run_head_to_head_suite",
]
