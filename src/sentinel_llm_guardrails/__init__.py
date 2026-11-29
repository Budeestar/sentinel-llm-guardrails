"""sentinel-llm-guardrails — hardened OWASP LLM Top 10 checks (MIT, stdlib only)."""

from .guardrails import (
    DEFAULT_INJECTION_SCORE_THRESHOLD,
    MAX_INPUT_CHARS,
    MAX_OUTPUT_CHARS,
    GuardrailResult,
    HeuristicInjectionScorer,
    LLMGuardrails,
    LLMGuardrailsService,
    _credit_card_match,
    _luhn_ok,
    normalize_for_detection,
)
from .agent_policy import (
    ActionDecision,
    ApprovalGate,
    ArgRule,
    Level,
    ToolPolicy,
    ToolRule,
)
from .classifier import InjectionClassifier, calibrate_threshold, featurize
from .telemetry import (
    AUDIT_ENABLED,
    DEFAULT_BREACH_POLICY,
    DEFAULT_TOTAL_BUDGET_MS,
    LATENCY_STATS,
    LatencyBudget,
    LatencyStats,
    TenantAuditTrail,
    get_audit_trail,
    safe_tenant_id,
)

__version__ = "0.5.0"
__all__ = [
    "GuardrailResult",
    "HeuristicInjectionScorer",
    "InjectionClassifier",
    "calibrate_threshold",
    "LLMGuardrails",
    "LLMGuardrailsService",
    "MAX_INPUT_CHARS",
    "MAX_OUTPUT_CHARS",
    "DEFAULT_INJECTION_SCORE_THRESHOLD",
    "normalize_for_detection",
    "featurize",
    "_luhn_ok",
    "_credit_card_match",
    "__version__",
    "AUDIT_ENABLED",
    "DEFAULT_BREACH_POLICY",
    "DEFAULT_TOTAL_BUDGET_MS",
    "LATENCY_STATS",
    "LatencyBudget",
    "LatencyStats",
    "TenantAuditTrail",
    "get_audit_trail",
    "safe_tenant_id",
    "Level",
    "ToolRule",
    "ArgRule",
    "ToolPolicy",
    "ActionDecision",
    "ApprovalGate",
]
