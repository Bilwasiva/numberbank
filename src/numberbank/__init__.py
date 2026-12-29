"""NumberBank v3.0: End-to-End Cryptographic, Semantic & Visual Integrity Gate.

Implements the formal two-pass AST anti-fabrication validator, cryptographic
measurement ledger with RFC-6962 binary Merkle trees and selective-disclosure
receipts, derived-metric expressions and hash chain, exact IEEE-754 canonical
rounding gate with strict ± CI key binding, Boundary I attestation, Boundary II
adversarial security gate (zero-width, Unicode homoglyphs, macro hijacks),
deterministic semantic claim verifier (directional inversions, false p-value
significance, inline delta arithmetic, cross-section contradictions), vector
figure & Tufte Lie-Factor visual distortion gate (PGFPlots + SVG), zero-dependency
pure-Python compiled PDF auditor, deterministic quick-fix auto-remediator, ML
ecosystem hooks (W&B, MLflow, PyTorch Lightning, LedgerSession), multi-format
adapters (LaTeX/siunitx, Markdown/Quarto, Jupyter, Typst), zero-dependency
publication SVG plots, and 8-system × 30-fault × 12-benign benchmark suite.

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
from numberbank.autofix import AutoFixResult, QuickFixPatch, autofix_manuscript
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
from numberbank.benchmark_v3 import (
    V3_BASELINE_META,
    V3_BENIGN_OPERATORS,
    V3_FAULT_OPERATORS,
    AttackBundle,
    V3HeadToHeadReport,
    check_fuzzy_tolerance_gate,
    run_v3_head_to_head_suite,
)
from numberbank.claims import ClaimFault, scan_claim_faults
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
from numberbank.figure_gate import (
    FigureAuditReport,
    FigureFault,
    audit_pgfplots_in_latex,
    audit_svg_figure,
    audit_svg_file,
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
from numberbank.integrations import (
    LedgerSession,
    import_lightning_csv,
    import_mlflow_run,
    import_wandb_summary,
)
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
from numberbank.merkle import (
    DisclosedKeyProof,
    LedgerMerkleTree,
    MerkleProofBundle,
    MerkleProofStep,
    MerkleVerificationResult,
    hash_merkle_leaf,
    hash_merkle_node,
    ledger_from_verified_receipt,
    verify_merkle_receipt,
    verify_single_proof,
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
from numberbank.pdf_audit import (
    PDFAuditReport,
    PDFExtractionResult,
    audit_pdf_against_ledger,
    build_minimal_pdf,
    extract_pdf_text,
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

__version__ = "3.0.0"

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
    "MerkleProofStep",
    "DisclosedKeyProof",
    "MerkleProofBundle",
    "MerkleVerificationResult",
    "LedgerMerkleTree",
    "hash_merkle_leaf",
    "hash_merkle_node",
    "verify_single_proof",
    "verify_merkle_receipt",
    "ledger_from_verified_receipt",
    "SecurityFault",
    "scan_security_faults",
    "normalize_unicode_numerals",
    "compute_ledger_hash_chain",
    "ClaimFault",
    "scan_claim_faults",
    "FigureFault",
    "FigureAuditReport",
    "audit_pgfplots_in_latex",
    "audit_svg_figure",
    "audit_svg_file",
    "PDFExtractionResult",
    "PDFAuditReport",
    "extract_pdf_text",
    "audit_pdf_against_ledger",
    "build_minimal_pdf",
    "QuickFixPatch",
    "AutoFixResult",
    "autofix_manuscript",
    "LedgerSession",
    "import_wandb_summary",
    "import_mlflow_run",
    "import_lightning_csv",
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
    "V3_BASELINE_META",
    "V3_FAULT_OPERATORS",
    "V3_BENIGN_OPERATORS",
    "AttackBundle",
    "V3HeadToHeadReport",
    "check_fuzzy_tolerance_gate",
    "run_v3_head_to_head_suite",
]
