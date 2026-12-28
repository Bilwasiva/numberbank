"""NumberBank: Mechanised Integrity Gates for LaTeX Research Papers.

Implements the formal two-pass AST anti-fabrication validator, cryptographic
measurement ledger, IEEE-754 canonical rounding gate, structural LaTeX gate,
and adversarial mutation benchmark suite specified in:

    Bilwasiva Basu Mallick (2026). "Mechanised Integrity Gates for
    Machine-Generated Papers: An Anti-Fabrication Validator and What It Caught."
    NeurIPS 2026 Workshop on AI-Native Academia (arXiv:2612.08443).
"""

from numberbank.ast_lexer import ContextKind, LatexASTLexer, NumericOccurrence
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
from numberbank.gate import AuditBadge, GateReport, NumberBankGate, UntracedDiagnostic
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
    MatchResult,
    ParsedNumericToken,
    diagnose_untraced_token,
    match_literal_to_entry,
    parse_numeric_token,
    round_half_to_even,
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

__version__ = "1.0.0"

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
