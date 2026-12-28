# Control map

How each control maps to common frameworks. The mappings show intent; this lab hasn't been
assessed against any of them.

| Control | Where | NIST SP 800-53 | NIST AI RMF | OWASP Top 10 for LLM apps (2025) |
|---|---|---|---|---|
| Signed tokens for every decision; roles from signed claims | `identity.py`, `Platform.who` | IA-2, AC-3 | Govern | |
| Registrant can't approve; one person, one approval | `Platform.approve` | AC-5 | Govern | |
| Risk tiers set approvals, accuracy bar and approval length | `policy.py`, `config/policy.json` | RA-3, CA-6 | Map | |
| Approvals expire after 90 or 180 days; reviews listed 30 days ahead | `Platform.expire_due`, `due_for_review` | AC-2 | Govern, Manage | |
| Manifest and prompt hashed; any change is a new version | `manifest.py`, `Platform.gate` | CM-3, CM-5 | Govern | |
| Tools only from the separate tool registry | `registry.py` | CM-7, SA-9 | Map | LLM03 Supply Chain |
| Evaluation and red-team gate before approval | `evals.py` | SA-11, CA-2 | Measure | LLM01 Prompt Injection, LLM06 Excessive Agency |
| Tool calls limited to the manifest and checked at call time | `Gateway.call` | AC-6, AC-3 | Manage | LLM06 Excessive Agency |
| Read-only SQL; PHI tables refused by gateway and database | `guards.py`, `Backends._authorize` | AC-6, SI-10 | Manage | LLM06 Excessive Agency |
| Outbound hosts limited to the egress list | `Gateway._guard` | SC-7 | Manage | LLM02 Sensitive Information Disclosure |
| PHI and PII masked in tool results and answers | `guards.redact`, `Runtime.run` | SC-28, SI-12 | Manage | LLM02 Sensitive Information Disclosure, LLM05 Improper Output Handling |
| Tool output marked untrusted and scanned for injection | `Gateway.call` | SI-10 | Manage | LLM01 Prompt Injection |
| Run and budget limits | `Runtime._preflight` | SC-5 | Manage | LLM10 Unbounded Consumption |
| Kill switch, effective on the next call | `Platform.kill`, `Gateway.live_check` | IR-4 | Manage | |
| Spans for every run, model step and tool call; alerts | `observe.py` | AU-2, AU-12, SI-4 | Measure | |
| Hash-chained, signed audit log with external anchors | `audit.py` | AU-9, AU-10 | Govern | |
