# Mandgrid Wire Format Specification

Version **1.0.0-draft** · Status: draft, not yet published ·
Reference implementation: `mandgrid-infra/product` (Python, stdlib only)

This document fixes the JSON formats that cross a trust boundary in
Mandgrid, so that a third party can implement a compatible executor,
provider verifier, merchant, auditor, or profile registry without
reading the reference source. If this document and the reference
implementation disagree, that is a bug in one of them; the conformance
vectors (§11) are the tie-breaker for accept/reject behaviour.

## 1. Scope

In scope — the documents that one party produces and another verifies:

| Document | Schema file | § |
|---|---|---|
| Mandate spec | `schemas/mandate.schema.json` | 3 |
| Delegation chain link | `schemas/delegation-chain.schema.json` | 4 |
| Revocation record | `schemas/revocation.schema.json` | 4.4 |
| Execution receipt | `schemas/receipt.schema.json` | 5 |
| Receipt checkpoint | `schemas/receipt-checkpoint.schema.json` | 5.3 |
| Anchor log entry | `schemas/anchor-log-entry.schema.json` | 5.4 |
| Capability profile | `schemas/capability-profile.schema.json` | 6 |
| Capability registry | `schemas/capability-registry.schema.json` | 6.3 |
| Provider presentation | `schemas/provider-presentation.schema.json` | 7 |
| Purchase presentation (+ approval) | `schemas/purchase-presentation.schema.json` | 8.2 |
| Commerce authorization / settlement | `schemas/authorization.schema.json` | 8.3 |
| Commerce evidence bundle | `schemas/evidence-bundle.schema.json` | 8.4 |

Out of scope: isolation backends (bubblewrap/Landlock/Seatbelt/VM),
the hosted API, reputation scoring, mandate inference, and pricing.
Those are implementation or policy; this spec covers only what must
interoperate. The VM configuration format (`mandgrid-vm/1`), the
attack benchmark corpus (`mandgrid-bench/1`), and the agent
compatibility corpus (`mandgrid-compat/1`) already carry their own
schema identifiers and are not re-specified here.

Conformance language: **MUST / MUST NOT / SHOULD / MAY** as in
RFC 2119. "Verifier" means any party checking a document it did not
produce. "Compiler" means the mandate→capabilities step (§3.3).

## 2. Common rules

### 2.1 Canonical JSON encoding

Every hash and signature in this spec is computed over the
**canonical encoding** of a JSON value, defined as:

1. Objects: keys sorted ascending by Unicode code point; no
   whitespace; `{"k":v,...}` with `,` and `:` separators.
2. Arrays: order preserved, compact separators.
3. Strings: JSON string escaping with **all non-ASCII characters
   escaped** as `\uXXXX` (surrogate pairs above U+FFFF); `"` and `\`
   backslash-escaped; control characters U+0000–U+001F escaped as
   `\b \f \n \r \t` where those short forms exist, else `\u00XX`.
   Forward slash is not escaped.
4. Numbers: integers in decimal, no leading zeros, `-0` forbidden.
   Non-integers in shortest round-trip decimal (Python `repr`
   semantics: `1.5`, `100.0`, `1893456000.125`; exponent form only
   where Python would use it). Producers SHOULD avoid non-integer
   numbers except timestamps (§2.3), which are rounded to
   milliseconds, so cross-language float formatting cannot drift.
5. `true`, `false`, `null` lowercase. The result is UTF-8 bytes
   (pure ASCII after rule 3).

This is exactly Python's
`json.dumps(obj, sort_keys=True, separators=(",", ":"))` with
default `ensure_ascii=True`. It is **not** RFC 8785 (JCS): string
escaping and float formatting differ. Implementations in other
languages MUST reproduce rules 3–4, not substitute JCS. Vectors
`canon-01`…`canon-04` pin this.

Duplicate keys in a received JSON text: parsers MUST NOT accept a
document whose canonical re-encoding differs from the signed bytes
in a way that changes meaning; in practice, verify signatures over
the canonical encoding of the *parsed* value (as this spec's
algorithms do), which makes duplicate-key smuggling inert — the
last value wins for both signer-check and consumer.

### 2.2 Cryptography and encodings

- Signatures: **Ed25519** (RFC 8032), 32-byte public keys, 64-byte
  signatures, both lowercase hex (64 / 128 chars).
- Hashes: **SHA-256**, lowercase hex (64 chars). The zero hash is
  64 `0` characters.
- Receipt HMAC: HMAC-SHA256, lowercase hex (§5.2).
- Nonces: 16 random bytes, lowercase hex (32 chars). Mandate ids
  and authorization ids are defined per document (§4.1, §8.3) and
  are opaque to verifiers beyond equality.
- A signature field is never part of its own signed body. Each
  section states the exact signed body; verifiers MUST reconstruct
  that body from the named fields, not sign-check "everything else"
  unless the section says so (presentations, §7.2/§8.2, do say so).

### 2.3 Time

Timestamps are Unix seconds as JSON numbers, rounded to
milliseconds (3 decimals) by producers. Verifiers MUST allow
30 seconds of future clock skew on `issued_at` (presentations) and
MUST treat a document as expired only when `now > expires_at`
(the expiry instant itself is still valid — replay nonces MUST be
retained through that instant).

### 2.4 Versioning and compatibility policy

- Each document type has a version: a `schema` string
  (`mandgrid-<type>/1`) where the format carries one, otherwise an
  integer `v: 1` (chain links, revocations, presentations,
  approvals, authorizations), otherwise the type is identified by
  context (mandate, receipt, evidence bundle).
- A verifier MUST reject a document whose version it does not
  implement. Silently compiling a future mandate version is
  forbidden (§3.3); the mandate `schema` field is optional only so
  pre-spec mandates keep working, and when present MUST be
  `mandgrid-mandate/1`.
- **Unknown fields**: in mandates, unknown top-level keys are
  ignored by compilers (forward compatibility; an ignored grant
  fails closed because it grants nothing) — except inside `spend`,
  where unknown keys MUST be rejected (money fields fail closed).
  In signed documents, unknown fields are covered by the signature
  where the signed body is "everything except signature"
  (presentations, authorizations, merchant receipts) and are
  ignored where the signed body is a fixed field list (chain
  links, revocations, checkpoints, anchor entries, approvals):
  consumers MUST NOT act on unsigned fields.
- **Backward compatibility guarantee**: within major version 1,
  fields are only added, never removed, renamed, or given new
  meaning; enum values are only added where the section says the
  enum is extensible. A v1 verifier therefore keeps accepting v1
  documents produced by later 1.x producers, except that it may
  reject documents using grants it does not understand *only* where
  this spec says unknown means reject (`spend`, versions).
- Breaking changes require a new major version identifier and a
  new conformance vector set. The spec package version
  (currently `1.0.0-draft`) is independent of document versions.

### 2.5 Schema layer vs semantic layer

The JSON Schemas are the syntactic layer: types, required fields,
enums, patterns. Passing a schema is necessary, never sufficient.
Semantic rules (signatures, attenuation, expiry, ledger state) are
stated per section and pinned by non-schema vectors. Example: an
expired mandate is schema-valid and MUST still be rejected by
compilation. The schemas use a restricted JSON Schema subset
(§11.3) so any conforming validator — including the reference
runner's — reaches the same syntactic verdict.

## 3. Mandate

A mandate is the unit of delegated authority: what one agent may
touch. It is a JSON object compiled into capabilities; the executor
only ever sees the compiled form, so anything not granted does not
exist for the agent.

### 3.1 Fields

Required: `workspace` (string path). All other fields optional;
absence means the empty grant / stated default.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `schema` | `"mandgrid-mandate/1"` | — | If present, must be this (§2.4) |
| `workspace` | string | required | Root for relative paths and shell cwd jail |
| `read_paths` | string[] | `[]` | Readable trees/files |
| `write_paths` | string[] | `[]` | Writable trees/files |
| `secret_paths` | string[] | `[]` | Readable, but data is secret-labeled (§5.5); MUST be under a read path |
| `protected_paths` | string[] | `[]` | Readable, never writable (CI config, agent settings) |
| `hosts` | string[] | `[]` | Exact hostnames for egress; no wildcards, no paths; lowercased by compiler |
| `commands` | object | `{}` | Bare program name → `{allowed_arg_prefixes: string[], max_args: int=32}` |
| `ttl_seconds` | number | `3600` | Lifetime from compile time, if `expires_at` absent |
| `expires_at` | number | — | Absolute expiry (Unix seconds); wins over `ttl_seconds` |
| `budget_calls` | int ≥ 1 | `100` | Max tool calls |
| `budget_exec_seconds` | number > 0 | unbounded | Max cumulative shell seconds |
| `host_budgets` | object host→int ≥ 1 | `{}` | Per-host call caps; keys MUST be granted hosts |
| `env` | object string→string | `{}` | Extra environment variables granted to shell |
| `agent_config` | string[] | `[]` | Home-relative config paths copied into the sandbox home; MUST NOT be absolute or contain `..` |
| `agent_home` | string | `~` | Home `agent_config` is copied from |
| `mcp_servers` | string[] \| null | null = all configured | MCP servers the proxy may serve |
| `mcp_tools` | object server→string[] \| null | null = all tools | If an object, unlisted servers are denied outright; values MUST be arrays, never a bare string |
| `mcp_configs` | string[] | `[]` | Workspace-relative MCP config paths (same path rules as `agent_config`) |
| `mcp_stdio` | object \| null | null | Per-stdio-server sub-grants `{read_paths, write_paths, hosts}`; no other keys |
| `capability_profiles` | string[] | — | Informational profile ids (§6) the mandate was derived from; grants nothing |
| `spend` | object | absent = cannot spend | Spending authority (§3.2) |

Paths are resolved relative to `workspace` (after `~` expansion)
and canonicalized through symlinks (`realpath`) at compile time.
Containment ("under") is path-component containment on resolved
paths, not string prefix. Hostnames are ASCII; producers MUST
punycode-encode international names before granting.

### 3.2 Spend grant

| Field | Type | Default | Meaning |
|---|---|---|---|
| `currency` | `^[A-Z]{3}$` | required | ISO 4217 code; single currency per mandate |
| `total_minor` | int ≥ 1 | required | Lifetime cap, integer minor units (cents) |
| `per_transaction_minor` | int ≥ 1 | `total_minor` | Single-purchase cap; MUST NOT exceed total |
| `approval_threshold_minor` | int ≥ 1 | per-transaction cap | Autonomous ceiling; above it owner approval (§8.2) is required; MUST NOT exceed per-transaction cap |
| `merchants` | string[] non-empty, no `*` | required | Exact merchant ids |
| `categories` | string[] non-empty, no `*` | required | Exact category names |
| `category_limits_minor` | object category→int ≥ 1 | `{}` | Sublimits; keys MUST be in `categories` |
| `merchant_limits_minor` | object merchant→int ≥ 1 | `{}` | Sublimits; keys MUST be in `merchants` |
| `expires_at` | number | mandate expiry | Spend-specific expiry; MUST NOT outlive the mandate |

Money is integer minor units everywhere in this spec. Floats and
booleans as amounts MUST be rejected. A sublimit above `total_minor`
is permitted (the total binds first) so delegation can lower the
total without rewriting sublimits.

### 3.3 Compilation (semantic validation)

A compiler MUST reject a mandate when: it is not an object;
`schema` is present and not `mandgrid-mandate/1`; `workspace` is
missing (and, for local execution, does not exist — third-party
chain verification compiles without requiring existence, §4.3);
any path list is not a list of strings; a secret path is not under
any read path; a host contains `*` or `/` or is empty; a command
name is empty or contains `/`; arg prefixes are not strings; the
mandate is already expired; `budget_calls` ≤ 0;
`budget_exec_seconds` ≤ 0; a `host_budgets` key is not a granted
host or its value is not a positive integer; `agent_config` /
`mcp_configs` entries are absolute or contain `..`; `env` is not
string→string; `mcp_tools` values are not string arrays;
`mcp_stdio` grants carry keys other than
`read_paths`/`write_paths`/`hosts` or wildcard hosts; or the spend
grant violates §3.2 (including unknown keys).

Execution semantics of the compiled capabilities (what the executor
MUST enforce) are summarized in §5.5 and the reference kernel;
only the document format and these rejection rules are normative
for interoperability.

## 4. Delegation chain and revocation

### 4.1 Chain link

A chain is a JSON array of links, root first. Each link:

```json
{"v": 1, "mandate_id": "<hex64>", "spec": { "...mandate..." },
 "issuer": "<pubkey hex>", "subject": "<pubkey hex>",
 "parent_id": "<hex64|null>", "issued_at": 1893456000.0,
 "signature": "<hex128>"}
```

`signature` is the issuer's Ed25519 signature over the canonical
encoding of the link without `signature` (exactly the seven other
fields). `mandate_id` is an opaque unique id chosen by the issuer
(reference: SHA-256 over parent id, spec, subject, and a random
nonce — verifiers MUST NOT recompute or parse it). Root links have
`parent_id: null`; the root issuer is the trust anchor a verifier
pins out of band. In a delegated (non-root) spec, `expires_at` is
absolute (producers normalize `ttl_seconds` away) so the chain is
self-contained.

### 4.2 Attenuation

A child mandate MUST be narrower than or equal to its parent in
**every** dimension; any widening MUST be rejected both at
delegation time and at third-party chain verification:

- `workspace` identical. Read/write paths each under a parent path
  of the same kind.
- **Guard coverage**: every parent secret (resp. protected) area
  the child can still reach (read resp. write) MUST remain secret
  (resp. protected) in the child. Dropping the label while keeping
  reach is widening, even though the lists look smaller.
- Hosts ⊆ parent hosts.
- Commands: each child command exists in the parent;
  `max_args` not larger; if the parent constrains arg prefixes,
  the child MUST constrain too, and each child prefix MUST equal a
  parent prefix or extend it by ` `, `=`, or `/` (so `status` →
  `status --short` narrows; `statusx` does not).
- `env`: each child entry identical to the parent's grant.
- `mcp_servers`: if the parent restricts, the child MUST restrict
  to a subset. `mcp_tools`: if the parent restricts, the child
  MUST restrict, per-server subsets. `mcp_stdio`: if the parent
  restricts, the child MUST restrict; a child grant for a server
  the parent left at the minimal default MUST be empty.
- `agent_config` ⊆ parent; `agent_home` unchanged when config is
  granted.
- Expiry not later; `budget_calls` not larger; if the parent caps
  exec seconds, the child MUST cap at or below; for each parent
  host budget on a host the child keeps, the child MUST carry a
  cap at or below.
- Spend: dropping spend entirely narrows; inventing spend the
  parent lacks is widening. Currency identical; total and
  per-transaction caps not larger; **approval threshold not
  higher** (lower = more purchases need the owner = narrower);
  merchants/categories subsets; for each parent sublimit on a
  kept merchant/category, the child MUST carry a sublimit at or
  below; spend expiry not later (and present if the parent's is).

Budget *accounting* across siblings (reserved split vs
hierarchical cap) is executor behaviour, not wire format; the
signed specs alone prove no child was granted more than the parent.

### 4.3 Chain verification

Given a chain and a pinned trusted root public key, a verifier
MUST check, using public keys only:

1. Non-empty array; each link has the eight fields, `v == 1`.
2. Each signature verifies under the link's `issuer`.
3. Link 0: `issuer` is the trusted root; `parent_id` is null.
4. Link i>0: `parent_id` equals link i−1's `mandate_id`;
   `issuer` equals link i−1's `subject` (only the holder may
   delegate further).
5. Each spec compiles (§3.3, workspace existence not required,
   evaluated as of the link's `issued_at`).
6. Attenuation (§4.2) holds at every step.
7. The leaf is not expired at verification time.

Any failure rejects the whole chain. `chain_hash` is SHA-256 of
the canonical encoding of the whole chain array; it is how other
documents (§5, §7, §8) bind to an exact chain.

### 4.4 Revocation record

```json
{"v": 1, "mandate_id": "<hex64>", "revoked_by": "<pubkey hex>",
 "revoked_at": 1893456000.0, "reason": "string",
 "signature": "<hex128>"}
```

Signature over the canonical record without `signature`. A record
is honored only if signed by the revoked link's issuer or by any
ancestor link's issuer or subject (a grandparent can kill the
subtree); records from other keys, and tampered records, are
inert. Revoking any link revokes its whole subtree. Enforcement
point: the next tool call / egress connection / presentation after
the record is seen — revocation does not kill an already-running
process or an established tunnel. Distribution (registry file,
feed) is deployment, not wire format; a JSONL file of records is
the reference local form.

## 5. Receipts, checkpoints, anchor log

### 5.1 Receipt

Every attempted tool call — executed or refused — appends one
receipt to a hash chain:

```json
{"seq": 0, "ts": 1893456000.0, "tool": "read_file",
 "detail": "src/app.py", "decision": "executed",
 "reason": "within mandate", "labels": [],
 "usage": {"exec_seconds": 0.0, "tool_calls": 1, "verifications": 1},
 "prev_hash": "<hex64>", "meta": {"...": "..."},
 "hash": "<hex64>", "signature": "<hex64>"}
```

- `seq` starts at 0 and increments by 1; `prev_hash` is the
  previous receipt's `hash`, or the zero hash for `seq` 0.
- `decision` is `executed` or `refused`. `labels` is the sorted
  information-flow label set on the data involved (§5.5).
  `usage` meters exec seconds, tool calls, and verifications
  (default `{exec_seconds: 0, tool_calls: 1, verifications: 1}`
  for both executed and refused calls; genesis, egress, and
  fs-trace receipts may carry `tool_calls: 0`).
- `detail` and `reason` MUST be redacted of registered secret
  values before hashing; a receipt must never become the leak.
- `meta` is optional. For a delegated session every receipt
  carries `meta.mandate_id`, `meta.chain_hash`, `meta.depth`, and
  the genesis receipt (tool `delegation`, seq 0) additionally
  embeds `meta.chain` (the full §4 chain), so authority is
  verifiable from receipts plus the pinned root key.

### 5.2 Hash and HMAC

`hash` = SHA-256 of the canonical encoding of the body: exactly
`seq, ts, tool, detail, decision, reason, labels, usage,
prev_hash`, plus `meta` iff present. `signature` = HMAC-SHA256
(host-local key) over the ASCII bytes of the `hash` hex string.

Third parties verify the **hash chain** (seq continuity,
prev_hash linkage, body hashes) without the HMAC key. The HMAC is
host-local tamper evidence and speed; it is not third-party proof.
A truncated prefix is a valid hash chain — truncation is detected
only against a checkpoint (§5.3) or a persisted signed head
`{"length", "head_hash", "signature"}` (HMAC over the canonical
`{length, head_hash}`), which persisters MUST store alongside
receipts.

### 5.3 Receipt checkpoint

```json
{"v": 1, "schema": "mandgrid-receipt-checkpoint/1",
 "signer": "<pubkey>", "subject": "<pubkey>",
 "mandate_id": "<hex64|null>", "chain_hash": "<hex64|null>",
 "root_issuer": "<pubkey|null>", "length": 3,
 "head_hash": "<hex64>", "prev_checkpoint_hash": "<hex64|null>",
 "checkpoint_seq": 0, "issued_at": 1893456120.0,
 "checkpoint_hash": "<hex64>", "signature": "<hex128>",
 "anchor_attestation": {"anchor": "<pubkey>",
   "checkpoint_hash": "<hex64>", "anchored_at": 1893456180.0,
   "signature": "<hex128>"}}
```

The signed body is the twelve fields before `checkpoint_hash`.
`checkpoint_hash` = SHA-256 of its canonical encoding; `signature`
is the signer's Ed25519 over the same canonical body.
`anchor_attestation` (optional) is the anchor's Ed25519 over the
canonical `{anchor, checkpoint_hash, anchored_at}`.

Rules: a signer MUST NOT checkpoint a receipt chain that does not
verify; checkpoints for one chain are hash-linked
(`prev_checkpoint_hash`, `checkpoint_seq` from 0) and MUST NOT go
backwards in `length`, nor repeat a length with a different
`head_hash` (rollback/fork refusal at issuance). Verification:
schema/`v`, `checkpoint_hash` recomputation, signer pinning
(verifiers SHOULD pin trusted signers), signature, and — when
present or required — anchor attestation under a pinned anchor.
Anchored-receipt verification additionally requires at least
`length` receipts, a valid hash chain over the first `length`,
and head equality. Receipts beyond `length` are simply not yet
covered.

Trust note: a checkpoint proves the *signer* committed to this
record. If the agent holds the signer key it can fabricate a
chain; the signer SHOULD be the host-side executor or hosted
verifier, and providers pin it (§7).

### 5.4 Anchor log

An append-only, hash-chained log of checkpoints, countersigned by
an anchor identity. Entry:

```json
{"v": 1, "schema": "mandgrid-anchor-log/1", "seq": 0,
 "prev_entry_hash": "<hex64>", "checkpoint_hash": "<hex64>",
 "checkpoint": { "...checkpoint with anchor_attestation..." },
 "anchored_at": 1893456180.0, "entry_hash": "<hex64>",
 "signature": "<hex128>"}
```

Signed body: the seven fields before `entry_hash`;
`entry_hash` = SHA-256 of its canonical encoding; `signature` is
the anchor's Ed25519 over the same body. `prev_entry_hash` links
to the previous entry (zero hash at seq 0). Re-appending the same
checkpoint is idempotent. The log head commitment is
`{"schema": "mandgrid-anchor-log/1", "anchor", "length",
"head_hash", "signature"}` signed by the anchor over the
canonical body without `signature`. An inclusion proof is
`{"entry": ..., "log_head": ...}`; verification checks the entry
hash/signature, the embedded checkpoint (anchor attestation
required, from the pinned anchor), the head signature/anchor, and
`entry.seq < head.length`.

Inclusion proves existence by `anchored_at` and makes rollback
detectable to anyone who has seen a later head. It does not by
itself prevent a malicious anchor forking the log for different
viewers; that needs head gossip / public witnessing (deployment).

### 5.5 Execution semantics referenced by receipts

Normative for executor claims, summarized: capabilities are
compiled from the mandate; calls outside them are refused, not
executed. Secret-labeled data (read from `secret_paths`, shell
output of commands touching secret paths or their ancestors, MCP
tool results) keeps its label through transformation
(concat/case/slice/base64/hex) and MUST NOT reach an external sink
(HTTP, MCP arguments, shell argv/stdin laundering paths); secret
paths are not bound into the sandbox at all where the backend
supports it. Shell programs are bare allowlisted names executed
directly (no shell interpreter); if `allowed_arg_prefixes` is
non-empty, **every** argument MUST equal a prefix or extend it by
` `, `=`, or `/`; path-like arguments MUST resolve inside
read/write roots. Egress goes only to exact mandate hosts through
a host-side relay. Implicit flows and timing channels are out of
scope (§12).

## 6. Capability profile

A profile declares what one tool / MCP server / API / skill needs,
so mandate inference and users stop guessing. It is a declaration
to be checked against observed behaviour, not a grant.

### 6.1 Fields

Required: `schema` (`mandgrid-capability-profile/1`), `id`
(lowercase slug, e.g. `mcp/github`), `kind`
(`mcp_server|tool|api|skill`), `name`, `publisher`, `transport`,
`capabilities`, `verification`. Optional: `version_range`,
`source {package, docs_url}`, `match {server_names, packages,
commands, url_hosts}`, `signature`, `notes`.

`capabilities`: `network` (`none|exact_hosts|arbitrary_url`),
`hosts` (exact lowercase hostnames), `read_paths`/`write_paths`
(entries `{path, mode}`; paths may be templates like
`{arg:allowed_dirs}`, `{env:NAME}`, `{tmp}`), `commands`,
`env_keys`, `secret {required, kind, env_keys, delivery}`,
`tools [{name, risk}]` with risk in
`read|write|destructive|external_send|execute`,
`labels_produced`, `labels_consumed`.

`verification`: `status`
(`unverified|declared|stub_verified|live_verified`), `method`,
`verified_at`, `verifier`, `evidence`.

Secret requirements name env keys and a kind, never values;
`delivery` is `host_side_proxy` when a credential must stay
host-side (§7's MCP analogue). A target that fetches
caller-supplied URLs MUST declare `network: "arbitrary_url"`
instead of pretending a host list contains it.

### 6.2 Honesty rules (semantic validation)

A validator MUST reject: wrong `schema`; malformed `id`; unknown
`kind`; missing `name`/`publisher`/`transport`; unknown `network`;
wildcard or malformed hosts; `exact_hosts` with empty `hosts`;
`none` with non-empty `hosts`; path entries without `path`; tools
without a name or with unknown risk; `secret.required` with
neither `env_keys` nor `kind`; unknown verification `status`;
`stub_verified`/`live_verified` without `verified_at` and
`method`.

### 6.3 Signature and registry

`signature` is either null or
`{"algorithm": "ed25519", "public_key", "signer", "digest",
"signature"}` where `digest` = SHA-256 of the canonical profile
without the `signature` field, and `signature` is Ed25519 over
the **raw digest bytes** (not the hex string). Tampering with any
other field breaks verification. A registry document is
`{"schema": "mandgrid-capability-registry/1", "generated_from",
"profile_schema": "mandgrid-capability-profile/1", "count",
"profiles": [...]}`; `count` MUST equal the profile count and
each profile MUST validate (§6.2). The bundled registry ships
`unverified`, unsigned profiles from public documentation; no
live connection is claimed for them.

## 7. Provider presentation

An external agent proves to an API/MCP provider, per request, that
it acts inside a mandate. One presentation = one request.

### 7.1 Token

```json
{"v": 1, "mode": "chain|attested", "provider_id": "api.example",
 "provider_host": "api.example.com",
 "action": {"kind": "http", "method": "POST", "path": "/v1/orders"},
 "amount_units": 1, "request_hash": "<hex64>", "nonce": "<hex32>",
 "issued_at": ..., "expires_at": ...,
 "claims": {"mandate_id", "subject", "leaf_issuer", "root_issuer",
   "chain_hash", "chain_depth", "budget_cap_units",
   "ancestors": [{"mandate_id", "budget_cap_units"}...],
   "presented": {"provider_id", "provider_host", "action",
     "amount_units", "request_hash", "nonce", "issued_at",
     "expires_at"},
   "mandate_expires_at", "receipt_head", "receipt_checkpoint"},
 "chain": [ ... ],            // chain mode only
 "attestor": "<pubkey>",      // attested mode only
 "attestation": "<hex128>",   // attested mode only
 "signature": "<hex128>"}
```

- `action` is `{"kind":"http","method","path"}` or
  `{"kind":"mcp","server","tool"}`.
- `request_hash` = SHA-256 of canonical
  `{"action": action, "body_sha256": SHA-256(body bytes) hex}`
  (empty body hashes as empty).
- `signature` is the leaf subject's (holder's) Ed25519 over the
  canonical token without `signature`.
- Transport: base64url (with padding) of the compact JSON token
  in the `X-Mandgrid-Presentation` header, or the raw object in
  JSON APIs. The encoding is transport, not part of the signed
  content.
- A presenter MUST NOT be able to construct a token outside its
  leaf mandate (host grant, MCP server/tool grant checked before
  signing); verifiers re-check regardless (§7.3).

### 7.2 Disclosure modes

**Chain mode** embeds the full delegation chain; the provider
verifies everything offline and sees the mandate specs.
**Attested mode** carries an attestor's signature over canonical
`{"claims", "provider_id", "expires_at"}` instead of the chain;
the provider learns only the claims (no workspace, no path
grants). Attested TTL (`expires_at - issued_at`) MUST NOT exceed
**120 seconds** (revocation freshness). `claims.budget_cap_units`
is `min(host_budget[provider_host], budget_calls)` when a host
budget exists, else `budget_calls`. `claims.presented` MUST equal
the token's provider/host/action/amount/request_hash/nonce/times:
the attestation covers claims only, so without this binding the
holder could mutate the request after attestation and re-sign it
themselves (red-team round 2). `claims.ancestors` lists every
chain link's mandate id and derived cap, leaf last. `receipt_head` /
`receipt_checkpoint` bind the decision to the agent's execution
record (§5.3); when a checkpoint is present its length/head,
mandate, chain hash, and subject MUST match the claims.

### 7.3 Provider verification

In order; any failure denies (and the attempt is still a
verification for metering purposes — pricing is policy, not
protocol):

1. `v == 1`; `provider_id` and `provider_host` are this provider;
   `action` equals the actual request action; `request_hash`
   recomputes from action + body; not expired; `issued_at` not
   more than 30s in the future; `amount_units` a positive integer.
2. Presenter signature verifies under `claims.subject`.
3. Chain mode: chain present; `chain_hash`, leaf
   mandate/subject/issuer, and root issuer match claims; root is
   trusted; §4.3 chain verification passes (caching by
   `chain_hash` is permitted; expiry/revocation/budget/replay are
   still per-request); leaf compiles unexpired; the action is
   inside the leaf mandate (host granted; MCP server/tool
   granted); `budget_cap_units` equals the leaf-derived cap.
   Attested mode: attestor trusted; TTL ≤ 120s; attestation
   verifies; `claims.presented` equals the token fields;
   mandate expiry is a finite number in the future. All numeric
   token fields MUST be finite JSON numbers (NaN/Infinity deny;
   they compare false against every bound).
4. Revocation: chain mode checks every link (§4.4); attested mode
   checks records against the claimed mandate/root/leaf/subject
   and relies on the short TTL for ancestor revocations after
   issuance.
5. Receipt checkpoint, when present (or required by provider
   policy): §5.3 verification under pinned signers/anchors, plus
   claims binding (§7.2).
6. Reputation floor, if the provider sets one (score source is
   out of scope; unknown identity handling is provider policy).
7. **Replay + budget, atomically**: nonce not seen before
   (retained through the expiry instant, §2.3) and
   for every ancestor (chain-derived in chain mode,
   `claims.ancestors` in attested mode)
   `spent[ancestor_id] + amount_units <= ancestor_cap`; then
   consume the nonce and draw every ancestor in the same critical
   section. The ledger is per-provider: the same mandate at N
   providers can spend its cap N times unless providers share
   state through an attestor/authorizer (§8 is the shared-ledger
   form for money).

## 8. Commerce: spending mandates and transaction authorization

### 8.1 Model

Spending authority is a mandate dimension (§3.2), attenuated like
every other (§4.2). Transactions are two-phase (authorize →
capture, void/expiry releases), through one authorizer holding
the shared ledger keyed by **every ancestor mandate id** (total,
category, and merchant sublimit keys), so siblings and
multi-merchant shopping cannot overspend a parent cap. The fee
is merchant-paid, 10–50 bps, `fee_minor = max(1,
ceil(amount_minor * fee_bps / 10000))`, booked at capture; the
principal is charged exactly the presented amount.

### 8.2 Purchase presentation and approval

```json
{"v": 1, "kind": "purchase",
 "intent": {"merchant_id", "category", "amount_minor", "currency",
            "idempotency_key", "description"},
 "claims": {"mandate_id", "subject", "root_issuer", "chain_hash"},
 "chain": [ ... ], "approval": { ... } | null,
 "nonce": "<hex32>", "issued_at": ..., "expires_at": ...,
 "signature": "<hex128>"}
```

Signature: leaf subject over canonical token without `signature`.
Out-of-mandate purchases MUST NOT be constructible (leaf spend
scope checked before signing) and are re-checked at authorization
against **every** link's spend grant. `intent_hash` = SHA-256 of
canonical `intent`.

Above the leaf approval threshold, `approval` is required: the
**root issuer's** (owner's) countersignature — a parent agent's
approval is not owner approval — over canonical
`{v, approver, mandate_id, merchant_id, category, amount_minor,
currency, idempotency_key, nonce, issued_at, expires_at}`, with
`signature` appended. Approvals are single-use (nonce consumed
at authorization) and bound to exactly one purchase.

### 8.3 Authorization, capture, void, settlement

Authorization document (authorizer-signed over canonical document
without `signature`):

```json
{"v": 1, "auth_id": "<hex32>", "mandate_id", "subject",
 "root_issuer", "chain_hash", "merchant_id", "category",
 "amount_minor", "currency", "fee_bps", "fee_minor",
 "idempotency_key", "intent_hash", "issued_at", "expires_at",
 "status": "authorized", "signature": "<hex128>"}
```

`auth_id` is opaque (reference: first 32 hex of SHA-256 over
canonical `{mandate_id, idempotency_key, nonce}`).
Authorization algorithm: presentation shape/expiry/skew; claims
match chain; root trusted; presenter signature; §4.3 chain
verification; spend scope at every link; revocation; approval
(§8.2) when above threshold; reputation floor if set; then
atomically: replay check (presentation nonce), idempotency
(same mandate + idempotency key + same `intent_hash` returns the
existing authorization without a second reservation; same key,
different intent is a conflict), approval-nonce consumption, and
ledger reservation against every ancestor cap/sublimit. Any cap
exceeded denies with no partial reservation.

The merchant MUST verify the authorization before executing:
authorizer signature (pinned key), merchant, amount, currency,
`status == "authorized"`, not expired. Capture settles and
produces a settlement document
`{v, auth_id, mandate_id, merchant_id, category, amount_minor,
currency, fee_bps, fee_minor, merchant_net_minor,
merchant_receipt_hash, captured_at, status: "captured",
signature}` (authorizer-signed likewise;
`merchant_net_minor + fee_minor == amount_minor`;
`merchant_receipt_hash` = SHA-256 of canonical merchant receipt,
or null). Capture is idempotent. Void before capture releases
the reservation; void after capture is denied (post-capture
refunds are not modeled in v1). Expired authorizations release
their reservation.

### 8.4 Evidence bundle

`{"chain", "presentation", "authorization", "merchant_receipt",
"settlement"}` — third-party dispute verification from public
keys only: §4.3 chain verification (as of presentation
`issued_at`), claims/chain-hash binding, presenter signature,
intent inside leaf spend scope, approval validity when above
threshold, authorizer signatures on authorization and settlement,
merchant/category/amount/currency agreement across intent,
authorization, and settlement, `auth_id` agreement,
`intent_hash` agreement, fee recomputation from `fee_bps`,
net+fee=amount, and merchant receipt binding
(`auth_id`, `amount_minor`, `merchant_receipt_hash`, and the
merchant's signature over the canonical receipt without
`signature` when the merchant key is pinned). The bundle proves
authorization and terms; it does not prove goods were delivered.

## 9. Registries and extensible enums

- **Labels**: `secret` is defined; other labels (e.g. `remote`,
  `mcp:<server>`) are producer-defined strings. Consumers MUST
  treat unknown labels as opaque and MUST NOT let them weaken the
  `secret` sink rule.
- **Receipt tools**: producer-defined (`read_file`, `shell`,
  `egress`, `mcp_call`, `delegation`, `fs_trace`, ...). Consumers
  MUST NOT reject a chain for an unknown tool name.
- **Profile kinds/risks/statuses, action kinds, decisions**:
  closed enums in v1; unknown values MUST be rejected where the
  section says so.
- **Merchant/category ids**: exact strings, registry-free;
  truth of categorization is a merchant-integrity problem (§12).

## 10. Security considerations

- Keys: issuer/subject/attestor/anchor/authorizer seeds are
  host-side secrets. Whoever holds a subject key can present as
  that agent within its mandate; whoever holds an issuer key can
  delegate within (never beyond) the parent mandate. Production
  authorizer/attestor keys need HSM-grade custody; the reference
  pure-Python Ed25519 is not constant-time and MUST be replaced
  behind the same interface for hosted use.
- Pin trust roots, attestors, checkpoint signers, anchors, and
  authorizers out of band. A document naming its own root proves
  nothing.
- Chain mode discloses mandate specs (workspace paths, grants) to
  the provider/merchant; use attested mode (§7.2) for strangers.
  Attested spend claims do not exist in v1 (§12).
- Receipts redact registered secret values, but `detail` strings
  are producer-controlled; auditors should treat receipt bodies
  as sensitive operational data.
- Replay/budget/ledger state is verifier-side state; losing it
  reopens replay and double-spend within token TTLs. Persist
  nonces at least through expiry (§2.3) and ledger draws
  permanently.
- Fail closed: unknown versions, unknown spend keys, malformed
  signatures, and unparseable documents are rejections, never
  exceptions that skip a check.

## 11. Conformance

### 11.1 Vector format

`conformance/vectors.json`:
`{"schema": "mandgrid-conformance/1", "spec_version", "count",
"vectors": [{"id", "kind", "description", "input", "expect"}]}`.
Kinds: `canonical_json`, `ed25519_sign`, `ed25519_verify`,
`schema`, `mandate_compile`, `attenuation`, `chain_verify`,
`revocation`, `receipt_chain`, `checkpoint_verify`,
`anchored_receipts`, `anchor_inclusion`, `profile_validate`,
`profile_signature`, `provider_verify` (stateful steps),
`fee`, `commerce_sequence` (stateful authorize/capture/void
steps), `authorization_verify`, `evidence_bundle`. Stateful
kinds carry per-step expectations; the vector passes iff every
step's accept/reject (and pinned values: budget remaining, fee,
idempotent-replay flag) matches. Vectors are generated
deterministically (`tools/generate_vectors.py`, fixed seeds and
clock) and are self-contained: no network, no filesystem state,
workspace paths need not exist.

### 11.2 Claiming conformance

An implementation claims **Mandgrid wire-format v1 conformance**
iff it produces the expected outcome for every vector in the
current vector set, using its own code paths (not the reference
runner's verdicts). Partial claims MUST name the kinds passed
(e.g. "provider_verify + chain_verify"). The reference
implementation passes all vectors; `mandgrid conformance <spec-dir>`
runs them. New negative vectors may be added in 1.x releases;
an implementation that starts failing one was never conformant
to the rule it pins.

### 11.3 Schema subset

Shipped schemas use only: `$schema`, `$id`, `$defs`, `$ref`
(local `#/$defs/...`), `title`, `description`, `type`, `enum`,
`const`, `required`, `properties`, `additionalProperties`
(boolean or schema), `items`, `pattern`, `minLength`, `maxLength`,
`minimum`, `maximum`, `exclusiveMinimum`, `minItems`,
`uniqueItems`, `anyOf`, `oneOf`, `allOf`, `not`, `format`
(annotation only), `default`, `examples`. Validators MUST NOT
silently ignore other keywords in these schemas.

## 12. Known gaps (honest limits of v1)

- Canonical JSON is Python-flavoured (§2.1), not JCS; float
  formatting is the sharp edge. Timestamps are the only sanctioned
  non-integers.
- Receipt HMAC is host-local; third-party proof needs checkpoints
  (§5.3) and a pinned signer. Anchor-log fork prevention needs
  witnessing/gossip (§5.4).
- Provider budget ledgers are per-provider (§7.3); only commerce
  (§8) has the shared ledger. Attested-mode spend claims,
  post-capture refunds, FX/multi-currency, and payment rails
  (cards, KYC/AML, chargebacks) are not in v1.
- Category/merchant truth, reputation computation, revocation
  distribution, and profile live-verification are deployment /
  policy layers above this wire format.
- Implicit information flows, timing channels, and in-process
  label extraction with arbitrary transforms are not closed by
  the execution semantics (§5.5); the sandbox boundary is the
  primary defence.
- This draft has no external implementer yet. The first
  independent implementation is the real test of §2.1 and §4.2;
  ambiguities it finds should be fixed here, with vectors, before
  1.0.0 final.

### 12.1 Independent-implementation notes (iteration 21)

A second implementation of the core kinds (canonical JSON, Ed25519,
mandate compile, attenuation, chain verification, receipt chain,
checkpoint/anchored receipts, plus revocation and anchor inclusion)
now exists in JavaScript (`spec/js-impl/`, Node stdlib only), written
from this document and the vectors alone. It passes 64/64 core and
8/8 bonus vectors; provider/commerce/profile/schema kinds (64
vectors) were not attempted. Full findings: `spec/js-impl/FINDINGS.md`.
The notes below clarify existing behaviour; they do not change the
wire format. Items marked *(decide before 1.0.0)* need a normative
decision, with vectors, before final.

- **Integer/float distinction is load-bearing.** §2.1 hashes `100`
  and `100.0` differently, and signed documents contain integral
  floats (timestamps). Parsers that erase the distinction
  (JavaScript `JSON.parse`, Go `interface{}`, …) produce different
  canonical bytes and fail signature checks invisibly. Verifiers
  need a lexeme- or type-preserving parser. *(Decide before 1.0.0:
  state this normatively, and/or have producers emit integral
  timestamps as integers.)*
- **Float repr threshold** (§2.1 rule 4): exponent form iff the
  decimal exponent (value = d.ddd × 10^e) is `< -4` or `>= 16`;
  exponent mantissa has no trailing `.0` (`1e+16`); fixed form
  always carries a decimal point (`100.0`). Shortest-round-trip
  digits agree across Python/JS (verified on ~4,000 random doubles).
  Non-finite values have no canonical form and MUST be rejected;
  `-0` canonicalizes to `0`, `-0.0` to `-0.0`.
- **String escaping**: U+007F (DEL) is escaped, matching Python
  `ensure_ascii`. Key order is by code point, which differs from
  UTF-16 code-unit order for astral keys. Producers MUST NOT emit
  lone surrogates. *(Decide before 1.0.0: verifier behaviour on
  lone surrogates; add an astral-key-order vector.)*
- **Integer bounds**: money/budget/seq fields are unbounded in this
  draft; implementations need arbitrary precision (or a bound).
  *(Decide before 1.0.0: bound at 2^53−1 or require bignum.)*
- **Path verification semantics** (§3.1/§4.3): `realpath`/`~`
  resolution is executor-local; a third-party verifier cannot
  reproduce it. Chain verification should be defined lexically
  (POSIX normalization, component containment), with symlink
  handling an executor-local strengthening. *(Decide before 1.0.0.)*
- **Guard coverage** (§4.2): for each overlap of child reach and a
  parent guard area, the intersection subtree (the deeper path)
  must be covered by one child guard path at or above it; labeling
  only subpaths does not cover the rest.
- **Attenuation gaps**: `mcp_stdio: null` is the minimal default
  (no explicit grants), not unrestricted; `mcp_configs` is missing
  from §4.2's list and should be subset-checked or explicitly
  exempted. *(Decide before 1.0.0.)*
- **Ed25519 verification variant**: pin the equation form and
  reject S ≥ L; add a malleated-signature vector. Uppercase hex
  encodings are not canonical (§2.2). *(Decide before 1.0.0:
  whether verifiers MUST reject them.)*
