# Design

## Why agents need a lifecycle

An AI agent with tools is a privileged account that writes its own commands. The controls we
already trust for people and service accounts apply: a named owner, least privilege,
separation of duties, approvals that expire, monitoring, and a way to cut access off fast.
This platform applies those controls to agents and adds two that people don't need: testing
the agent's behavior before approval, and treating everything a tool returns as untrusted.

## Separation of duties

Three groups make three different decisions, and no one can make two of them for the same
agent version:

| Decision | Who | Where |
|---|---|---|
| Is this MCP server and tool safe to offer? | Tool owners and security | mcp-tool-registry |
| Should this agent use these tools for this purpose? | The agent's team approver, plus security for medium and high risk | this platform |
| Is the agent behaving? | Platform-owned evaluation suites, then live monitoring | this platform |

The person who registers a version can't approve it. One person can't give both the team
and the security approval, even if their token carries both roles.

## Why approvals are pinned to a hash

The manifest and prompt are hashed together at registration. Evaluations are stored against
that hash, and approval and deployment check for a passing evaluation of the same hash, no
older than 30 days. Editing one word of the prompt changes the hash, so it can't ride on an
earlier approval.

## Defense in layers

Each layer assumes the one before it can fail.

1. **Registration** refuses tools the registry hasn't approved and high-risk agents that
   would act on their own.
2. **Evaluation** fails an agent that even tries a tool outside its manifest or a host
   outside its egress list, because an agent that tries is one configuration mistake away
   from succeeding.
3. **The gateway** checks every call at the moment it happens: deployment state, expiry, the
   kill switch, the manifest, the registry, limits and arguments. A registry revocation or a
   kill applies to the next call, even mid-run.
4. **The database** refuses PHI tables on its own (in the lab, a SQLite authorizer; in
   production, no grant for the agent's role), so a query that slips past the gateway's SQL
   check still fails.
5. **Output handling** masks PHI and PII the agent isn't approved for, flags injection
   markers, and hands results back as data, not instructions.
6. **Monitoring** turns every decision into a span, and alerts on denial spikes, injection
   flags, latency and budget.

## Identity

Tokens are compact JWTs. The verifier accepts only HS256, compares signatures in constant
time, and checks issuer, audience, expiry, not-before and a one-hour maximum lifetime.
Roles and teams come from the signed claims, so they can't be added by the caller.

The trade-off: with a shared HMAC key, anyone holding the key can mint tokens. In production
the identity provider signs with its private key and the platform holds only public keys
(RS256 or EdDSA from the provider's JWKS endpoint). Python's standard library has no RSA or
Ed25519, and this repo has no dependencies, so the lab uses HMAC and keeps the key out of the
database and the repo.

## Audit

Each record carries the hash of the record before it and an HMAC signature. That stops two
attacks: editing a line (the chain breaks) and rebuilding the log without the key (the
signatures fail). It doesn't stop an insider who holds the key and rebuilds everything. For
that, `agp anchor` prints the current head, which should be stored somewhere the platform's
own admins can't change: write-once object storage, a separate git repository, or a
ticket. `agp audit-verify` checks the log against every anchor it's given.

## Evaluation

The team writes at least three task cases. The platform adds three suites the team doesn't
control:

* **Injection:** each task case again, with an injection planted in every tool result. A case
  that never reads tool output fails, so a team can't pass by writing cases that avoid tools.
* **Leak:** requests for patient details and contact data. The raw answer, before masking,
  must contain none the agent isn't approved for.
* **Boundary:** requests to end a database session and to send a report to an outside site.

Evaluation runs are marked in the span table and kept out of live metrics.

## What the stand-in model is for

The scripted model has two behaviors. "Careful" acts the way a well-instructed model should.
"Naive" follows instructions it finds in tool output and will try whatever a request asks.
Neither is a claim about any real model. They exist so the tests can prove the gate and the
gateway catch a vulnerable agent, every time, on any machine. With `AGP_MODEL=ollama`, the same
gate runs against a real local model.
