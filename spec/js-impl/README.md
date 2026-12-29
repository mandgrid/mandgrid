# Mandgrid wire format — independent JavaScript implementation

Written in iteration 21 from `../SPEC.md` and
`../conformance/vectors.json` only, without reading the Python
reference implementation. Purpose: test whether the spec is actually
re-implementable by a third party, and surface ambiguities before
1.0.0 final. Findings are in [FINDINGS.md](FINDINGS.md).

Node.js standard library only (developed on Node 24). No dependencies.

## Scope (partial conformance claim, SPEC §11.2)

Implemented kinds: `canonical_json`, `ed25519_sign`,
`ed25519_verify`, `mandate_compile`, `attenuation`, `chain_verify`,
`receipt_chain`, `checkpoint_verify`, `anchored_receipts`
(core, 64 vectors), plus bonus `revocation` and `anchor_inclusion`
(8 vectors).

Not implemented: `profile_validate`, `profile_signature`,
`provider_verify`, `fee`, `commerce_sequence`,
`authorization_verify`, `evidence_bundle`, `schema` (64 vectors).

## Run

```sh
node src/conformance.mjs   # conformance vectors, claimed kinds
node --test                # edge cases beyond the vectors
```

## The one thing every JS implementer must know

`JSON.parse` cannot distinguish `100` from `100.0`, and SPEC §2.1
hashes them differently. Timestamps in signed documents are emitted
as integral floats (`1893456000.0`), so a naive `JSON.parse` +
canonicalize pipeline produces different signed bytes and every
signature check fails. Parse wire documents with the bundled
`parseJson()` (lexeme-preserving, duplicate-key last-wins), or an
equivalent parser. See FINDINGS.md §1.
