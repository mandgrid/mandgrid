# Independent-implementation findings (iteration 21)

Method: implemented from `SPEC.md` + `conformance/vectors.json` only;
the Python reference source was not read. Result: **core claimed
kinds 64/64, bonus kinds 8/8** (of 136 vectors; 64 not attempted —
profiles, provider, commerce, schema layer). Canonical encoding was
additionally fuzz-compared against the spec's stated definition
(Python `json.dumps(..., sort_keys=True, separators=(",", ":"))`,
`ensure_ascii=True`): 3,998 random doubles plus boundary cases,
**0 mismatches**.

The spec is re-implementable. The ambiguities below are ordered by
how likely they are to bite the next implementer. Each entry states
what this implementation chose; none of the choices required changing
wire behaviour, and the SPEC.md notes added alongside this file are
clarifications, not breaking changes.

## 1. Integer vs float is load-bearing and parsers destroy it (biggest)

§2.1 hashes `100` and `100.0` differently, and signed documents
contain integral floats everywhere (`issued_at: 1893456000.0`,
receipt `ts`, `usage.exec_seconds: 0.0`). JavaScript's `JSON.parse`
(and Go's `encoding/json` into `interface{}`, etc.) erases the
distinction, so the obvious implementation fails every signature
check for a reason that is invisible in the parsed values. The spec
never warns about this. This implementation ships a
lexeme-preserving parser (`parseJson`) and tags numbers.
Recommendations for 1.0.0 final, either or both:

- State normatively that verifiers MUST use a parser preserving the
  integer/float distinction (and arbitrary-precision integers, §3).
- Or have producers emit integral timestamps as integers. That
  changes signed bytes for new documents only, but two producer
  generations would then emit different canonical forms for the same
  instant; verifiers don't care (they canonicalize what they parsed),
  so it is safe — but it must be decided before external producers
  exist.

Related: a programmatic JS `100.0` is indistinguishable from `100`;
this implementation requires `JsonNumber.fromFloat(100)` to mean the
float. Any language with one number type has the same trap on the
producer side.

## 2. Float repr rule is named, not specified

§2.1 rule 4 says "Python `repr` semantics … exponent form only where
Python would use it" without stating the threshold. It is: exponent
form iff the decimal exponent (value = d.ddd × 10^e) is `< -4` or
`>= 16`; mantissa has no trailing `.0` in exponent form (`1e+16`,
not `1.0e+16`); fixed form always carries a decimal point
(`100.0`). Shortest-round-trip digits are the same in JS and Python
(both Grisu/Ryu-class), so with the threshold stated, the rule is
fully portable — verified on 3,998 random doubles, 0 mismatches,
including subnormals and `5e-324`. Non-finite values (`1e999`
parses to infinity in both Python and JS; Python `json.dumps` emits
the invalid token `Infinity`) are unaddressed: this implementation
rejects them in canonicalization. `-0` canonicalizes to `0`,
`-0.0` to `-0.0`; §2.1's "`-0` forbidden" should say which.

## 3. Unbounded integers

Money, budgets and `seq`/`length` have no stated bound. Python ints
are arbitrary precision; JS `Number` loses exactness above 2^53 and
Go/Rust fixed-width types overflow. This implementation carries
amounts/budgets as `BigInt` and preserves integer lexemes for
hashing. The spec should either bound these fields (e.g. ≤ 2^53−1,
which also makes them safe in every JSON stack) or state that
implementations MUST handle arbitrary precision. A spend cap of
`9007199254740993` minor units is the kind of input that otherwise
verifies differently across implementations.

## 4. String escaping and key order details

- DEL (U+007F): §2.1 says non-ASCII and controls are escaped; Python
  `ensure_ascii` also escapes U+007F. This implementation escapes it
  (matching the stated Python definition). One sentence in the spec
  would remove the guess.
- Lone surrogates (`"\ud800"`): Python and JS both carry them and
  re-escape them identically; stricter parsers (Go replaces with
  U+FFFD) would canonicalize differently and fail signature checks.
  Worth a sentence: producers MUST NOT emit lone surrogates;
  verifiers' behaviour on receipt is unspecified.
- Key sorting "by Unicode code point" is stated, good — but note it
  differs from UTF-16 code-unit order (JS default, Java) for astral
  keys vs U+E000–U+FFFF keys. Implemented by code point; pinned by
  a test here, not by a vector. A vector would help.
- Duplicate keys: §2.1's last-wins-via-re-encoding argument holds
  and is implemented in `parseJson`.

## 5. Path resolution cannot be reproduced by a third party

§3.1: paths are "canonicalized through symlinks (`realpath`) at
compile time", relative to `workspace`, after `~` expansion. A
provider verifying a chain (§4.3) is on another machine: the
workspace may not exist (the spec acknowledges this for existence),
symlinks differ, `~` is a different home, and case sensitivity /
separator rules differ by OS. Attenuation and secret-coverage
verdicts can therefore differ between the executor that compiled the
mandate and a third-party verifier — e.g. child read path `SRC`
vs parent `src` on a case-insensitive filesystem, or a symlinked
`src` pointing outside the workspace. This implementation resolves
lexically (POSIX rules, `~` = local home) and containment is
component-wise. The spec should define the *verification* semantics
separately from local execution: e.g. lexical POSIX normalization
for chain verification, with realpath/symlink handling an
executor-local strengthening. Also unstated: whether `workspace`
identity in attenuation is string equality or resolved-path equality
(this implementation: resolved), empty path entries (rejected here),
and backslash/drive-letter forms in `agent_config` (rejected here).

## 6. Guard coverage (§4.2) needs the formalization

"Every parent secret area the child can still reach MUST remain
secret" is correct but easy to implement wrong (e.g. checking only
that child secret paths are a superset of parent secret paths, or
only direct containment). The working rule: for each overlap of a
child reach path and a parent guard area, the intersection subtree
(the deeper of the two) must be covered by a single child guard
path at or above it; partial labeling of subpaths does not cover
the rest of the subtree. Also unstated: child *write* reach into a
parent secret area (overwrite without read) and child *read* reach
into protected areas (protected is readable by design). This
implementation follows the spec's resp. read/write wording
literally; write-into-secret is constrained only by write-path
attenuation. Worth confirming that is intended.

## 7. Smaller under-specifications (choice made here in parentheses)

- Host validation beyond `*`/`/`/empty: ports, trailing dot,
  underscores, label rules, uppercase in `host_budgets` keys
  (strict DNS labels after lowercasing; budget keys lowercased).
- `commands` grant: unknown keys (ignored), `max_args` range
  (positive), empty arg prefix (accepted, matches almost nothing),
  command names with spaces (accepted).
- `ttl_seconds <= 0` (rejected), `ttl_seconds` invalid while
  `expires_at` present (type-checked, value ignored), empty
  `workspace`/path/env-key strings (rejected).
- `mcp_stdio: null` semantics: §4.2 "if the parent restricts" does
  not say whether null is unrestricted or the minimal default.
  Read as minimal default (child grants must be empty), consistent
  with §4.2's last clause — but this is inference, not text.
- `mcp_configs` and `capability_profiles` are absent from §4.2's
  attenuation list. `mcp_configs` subset is enforced here
  (fail-closed); if the reference does not, a chain could verify
  here-rejected / there-accepted. Either add it to §4.2 or state it
  is intentionally unconstrained.
- Spend: already-expired spend grant at compile (rejected);
  explicit-presence rule for spend `expires_at` in attenuation
  (enforced literally); duplicate merchants/categories (deduped).
- Chain: §4.3 step 1 "the eight fields" vs §2.4 unknown-field
  ignoring for fixed-body documents (require eight, ignore extras);
  duplicate `mandate_id` in one chain (rejected); `issued_at`
  ordering/futurity (unchecked); intermediate-link expiry at verify
  time (only leaf checked, per text); root spec with `ttl_seconds`
  (expiry anchored at root `issued_at` for attenuation).
- Checkpoint: `length: 0` head hash (zero hash assumed in anchored
  verification), `checkpoint_seq`/`prev_checkpoint_hash` linkage
  consistency (enforced), absent trusted-signer/anchor lists in
  vectors (treated as "no pinning" — the API contract for pinning
  should be stated, since §5.3 says verifiers SHOULD pin).
- Receipts: empty chain (valid prefix), unknown fields (ignored,
  fixed body), `labels` sortedness/uniqueness (enforced), `usage`
  extra fields (ignored), `meta` must be an object (enforced),
  HMAC `signature` format (hex64 checked, value unverifiable).
- Ed25519 verification variant: OpenSSL (used here) rejects
  S ≥ L malleations and small-order keys; a pure-Python RFC 8032
  implementation may accept some of these depending on its equation
  form (cofactored vs cofactorless). The spec should pin the
  verification equation and S range, or vectors should include a
  malleated signature. Uppercase hex is rejected here (§2.2 says
  lowercase; whether verifiers MUST reject is unstated).

## 8. What was *not* tested by this iteration

Provider presentations, commerce, profiles and the schema layer
(64 vectors) were out of scope, so §7/§8/§6/§11.3 remain
single-implementation. The stateful kinds (replay/budget/ledger)
are where a second implementation is most likely to diverge on
ordering and atomicity semantics; they are the natural next target.
