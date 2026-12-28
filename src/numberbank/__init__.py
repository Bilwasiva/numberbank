"""NumberBank: Mechanised Integrity Gates for LaTeX Research Papers.

Implements the formal two-pass AST anti-fabrication validator, cryptographic
measurement ledger, IEEE-754 canonical rounding gate, structural LaTeX gate,
multi-file project resolver, onboarding migrator, Boundary I attestation,
table/provenance generators, ML workflow importers, and adversarial mutation
benchmark suite specified in:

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
from numberbank.project import (
    MultiFileGateReport,
    ProjectGraph,
    discover_project_files,
    gate_project,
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

__version__ = "1.1.0"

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
    "ParsedNumericToken",
    "MatchResult",
    "LedgerMatcherIndex",
    "parse_numeric_token",
    "round_half_to_even",
    "match_literal_to_entry",
    "diagnose_untraced_token",
    "ContextKind",
    "NumericOccurrence",
    "LatexASTLexer",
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
    "MigrationReplacement",
    "MigrationIssue",
    "MigrationResult",
    "RepoPaperAudit",
    "RepoAuditReport",
    "migrate_manuscript",
    "audit_repository",
    "generate_booktabs_table",
    "generate_provenance_table",
    "record_dict",
    "import_json_metrics",
    "import_csv_metrics",
    "AttestationVerification",
    "EntryDiff",
    "LedgerDiff",
    "create_attestation",
    "verify_attestation",
    "diff_ledgers",
    "BinomialCI",
    "clopper_pearson_ci",
    "fishers_exact_two_sided",
    "mcnemar_test",
    "newcombe_wilson_diff_ci",
    "seed_ci_half_width",
    "FAULT_OPERATORS",
    "BENIGN_OPERATORS",
    "BenchmarkSummary",
    "BenchmarkHarness",
]
