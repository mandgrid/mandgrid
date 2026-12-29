# Mandgrid specification package

- `SPEC.md` — wire format specification v1.0.0-draft (mandate,
  delegation chain, revocation, receipt + checkpoint + anchor log,
  capability profile, provider presentation, commerce documents;
  canonical JSON, versioning/compatibility policy, conformance
  rules, honest limits).
- `schemas/` — JSON Schemas (restricted subset, SPEC.md §11.3),
  one per document type.
- `conformance/vectors.json` — 136 deterministic conformance
  vectors (positive and negative, stateful sequences included).
- `tools/generate_vectors.py` — regenerates the vectors
  byte-for-byte from the reference implementation with fixed
  seeds/clock.

Run: `mandgrid conformance .` from this directory (reference
implementation in `../product`), or
`PYTHONPATH=../product/src python3 -m mandgrid.cli conformance .`

Status: draft, unpublished. No external implementer yet — see
SPEC.md §12.
