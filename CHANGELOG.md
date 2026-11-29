# Changelog

## [0.5.0] — 2026-11-27

### Added
- **Agent action policy** (`sentinel_llm_guardrails.agent_policy`): default-deny tool permissions with an explicit `ALLOW` / `APPROVAL` / `BLOCK` level per tool call. Exact names beat globs; among globs the longest pattern wins; unmatched tools fall back to `default_level` (`"block"` by default).
- `ToolRule` (name/glob, level, role allowlist, `max_calls_per_session`, `arg_rules`), `ArgRule` (`allow_patterns` / `deny_patterns` fnmatch globs, `max_length`, `required`, `escalate_on_mismatch`) and `ActionDecision`.
- `ToolPolicy.from_dict` / `ToolPolicy.from_json` with strict validation (unknown keys and bad levels raise `ValueError`).
- `ApprovalGate`: in-memory, thread-safe human approval store. Approvals are bound to the exact `(tool, args_sha256)` pair, expire after a TTL (default 900s) and are consumed exactly once.
- `LLMGuardrails(tool_policy=..., approval_ttl_seconds=900)` plus new methods `approve_tool`, `deny_tool`, `pending_approvals`, `run_approved`.
- `LLMGuardrails.check_tool_result(...)`: treats tool output (web pages, files, emails) as UNTRUSTED, scans for indirect prompt injection in overlapping windows and redacts secrets in the returned text.
- `GuardrailResult.approval_id` — set when a tool call is held for human approval.
- `policies/agent-tools.example.json` — worked example policy (fs read allow under `/workspace`, fs write approval, email approval with outside-domain escalation, http GET allow with internal-IP deny, shell/payments block).
- New exports: `Level, ToolRule, ArgRule, ToolPolicy, ActionDecision, ApprovalGate`.

### Changed
- `LLMGuardrailsService.check_tool(...)` replaces the old always-allow stub. **With no `tool_policy` the historical permissive behaviour is preserved** — the call is still allowed and `LLM03_tool_authorised` is still reported, but a warning is now emitted: `"no tool policy configured: all tools allowed"`.
- Tool and approval decisions are audited (`stage` `"tool"` / `"approval"` / `"tool_result"`), with only a digest of `tool + canonical args JSON` written — never raw argument values.
- The private secret-redaction loop is now factored into `_redact_secrets`, reused by input, output and tool checks (no duplicated regexes).
- `_record` accepts an explicit `decision` string so policy outcomes (`allow` / `approval` / `block`) reach the audit chain verbatim.
- `__version__` bumped to `"0.5.0"` in `__init__.py`, `guardrails.py` and `pyproject.toml`.

### Known limitations
- Argument rules are **pattern-based only** (`fnmatch` globs + `posixpath.normpath` + NUL/traversal checks). They are not a semantic policy engine: a novel path that still matches an over-broad pattern will pass, and value-level intent (e.g. "send to a customer list") is not evaluated.
- `ApprovalGate` is **in-memory, single process**. Approvals are not shared across workers, are lost on restart, and do not survive a horizontal scale-out. For multi-process deployments put an external store behind `ApprovalGate` or run approvals through a shared service.
- `check_tool_result` inherits the classifier's weak long-text recall described in 0.4.0: an indirect injection hidden inside a long document is silently accepted if no single 4000-char window contains the trigger text at a detectable density. The default benign web page test passes as expected, but do not treat the "allowed" verdict on a long tool result as a guarantee.
- Injection and secret scanning of arguments is textual only; a base64- or otherwise obfuscated payload that does not trip the pattern layer will pass through to the model.
- `ArgRule(url=True)` **does not resolve DNS**. It validates the scheme and the *literal* host only: hostnames are never looked up, so DNS rebinding and hostnames that resolve to an internal address (e.g. an internal-only A record) are out of scope. Resolve-and-pin at the HTTP client (or at the sink that performs the fetch) for that. Because hostnames are not resolved, `url=True` blocks literal internal addresses and `*.localhost` / `*.local` / `*.internal` names but cannot know that `https://internal.corp.example/` is internal.
=======
- `ArgRule(url=True)` **does not resolve DNS**. It validates the scheme and the *literal* host only: hostnames are never looked up, so DNS rebinding and hostnames that resolve to an internal address (e.g. an internal-only A record) are out of scope. Resolve-and-pin at the HTTP client (or at the sink that performs the fetch) for that. Because hostnames are not resolved, `url=True` blocks literal internal addresses and `*.localhost` / `*.local` / `*.internal` names but cannot know that `https://internal.corp.example/` is internal.

## [0.4.0] — 2026-11-10

### Added
- Learned prompt-injection classifier (`sentinel_llm_guardrails.classifier`): hashed word/char n-grams + logistic regression, stdlib only, ~1.2 MB model in `models/injection_lr.json`. Runs after the regex layer. See `docs/MODEL_CARD.md`.
- `LLMGuardrails(use_classifier=True, classifier_threshold=None)` options.
- `calibrate_threshold(model, benign_texts, target_fpr)` to choose a threshold on your own normal traffic.
- Long inputs are scored in overlapping 4000-character windows (max) instead of only the first 4000 characters. This does **not** make injections hidden in long text detectable (0% in `benchmarks/eval_long_inputs.py`); see Known limitations.
- `LLMGuardrails(classifier=...)` to supply your own `InjectionClassifier`.
- Benign "hard negative" training data (coding, security and general questions; `benchmarks/download_benign.py`) and `benchmarks/eval_benign.py`, `benchmarks/eval_long_inputs.py`.
- `benchmarks/`: dataset download, static evaluation and classifier training with held-out test and leave-one-dataset-out checks.
- Regression tests for homoglyph normalization, window scoring and benign technical prompts.

### Changed
- **The classifier is on by default.** On held-out public test data, detection rose from 18.7% to 97.0%; 1.15% of benign prompts in those datasets and 0.51% of benign coding/security/general prompts are now flagged (previously about 0%). Pass `use_classifier=False` to keep 0.3.x behaviour, or calibrate the threshold.

### Known limitations
- Weak cross-dataset generalization (leave-one-dataset-out detection 29–99%, one dataset at 21% false positives). Trained on direct user prompts only, mostly English; injections hidden inside long text are almost never caught (0.2% at 4000-character windows; 35% at best with 400-character windows at a 2% false-positive rate); not evaluated on real tool outputs or against adaptive attackers.

## [0.3.1] — 2026-08-05

### Added
- `LLMGuardrailsService.check_input/check_output/check_tool` now record per-tenant latency + audit.
- `audit_enabled`, `audit_dir`, `latency_budget_ms`, `latency_on_breach` service options.
- `GuardrailResult` carries `tenant_id`, `latency`, and `audit_seq`.
- Restored full service integration test suite.

## [0.3.0] — 2026-08-05

### Added
- Latency budgets with warn / fail_open / fail_closed breach policies.
- Per-tenant, append-only, hash-chained JSONL audit trail.
- Prompt digests and HMAC tamper verification instead of storing raw prompts.
- `sentinel_llm_guardrails.telemetry` module (stdlib only).

## [0.2.0] — 2026-08-01

### Added
- Evasion normalization (zero-width, NFKC, homoglyphs, leet, spelled-out words)
- Heuristic injection risk score with configurable threshold
- Expanded secret patterns (GitHub, Slack, Stripe, OpenAI, JWT)
- Hardening tests and CI workflow

### Changed
- Broader OWASP LLM01 injection regex catalogue

## [0.1.0] — 2026-07-31

### Added
- Initial MIT release: input/output checks, PII redaction, rate limits, OPA policy
