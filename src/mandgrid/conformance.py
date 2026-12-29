"""Conformance runner for the Mandgrid wire-format specification.

The specification package (mandgrid-infra/spec/) fixes the JSON
formats a third party needs to interoperate: mandate, delegation
chain, revocation, receipt + checkpoint + anchor log, capability
profile, provider presentation, and the commerce documents. This
module is the executable half of that package:

- ``validate_schema(document, schema)`` -- a deliberately small
  JSON Schema (draft 2020-12) subset validator, stdlib only. It
  supports exactly the keywords the shipped schemas use and
  *rejects* schemas using anything else, so the spec can never
  silently depend on a keyword the reference runner ignores.
- ``run_vectors(vectors, schemas)`` -- executes conformance test
  vectors (positive and negative) against the reference
  implementation and reports per-vector pass/fail. A third-party
  implementation claiming conformance must produce the same
  accept/reject outcome for every vector; the vector format is
  itself specified in SPEC.md §11.

Schema validity is only the syntactic layer. Most vectors are
semantic (signatures, attenuation, replay, ledger state): a
document can be schema-valid and still must be rejected.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

CONFORMANCE_SCHEMA = "mandgrid-conformance/1"

_SUPPORTED_KEYWORDS = {
    "$schema", "$id", "$defs", "$ref", "title", "description",
    "type", "enum", "const", "required", "properties",
    "additionalProperties", "items", "pattern", "minLength",
    "maxLength", "minimum", "maximum", "exclusiveMinimum",
    "minItems", "uniqueItems", "anyOf", "oneOf", "allOf", "not",
    "format", "default", "examples",
}


class ConformanceError(Exception):
    """A schema or vector file this runner cannot interpret."""


# ------------------------------------------------------------ schema subset

def _check_keywords(schema, path="$"):
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key not in _SUPPORTED_KEYWORDS \
                    and not path.endswith(("/properties", "/$defs")):
                raise ConformanceError(
                    f"unsupported JSON Schema keyword {key!r} at {path}")
            _check_keywords(value, f"{path}/{key}")
    elif isinstance(schema, list):
        for i, value in enumerate(schema):
            _check_keywords(value, f"{path}/{i}")


def _type_ok(value, type_name) -> bool:
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) \
            and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    raise ConformanceError(f"unknown schema type {type_name!r}")


def validate_schema(document, schema, *, _root=None,
                    _path="$") -> list[str]:
    """Errors for ``document`` against the schema subset ([] = valid).

    ``format`` is annotation-only in this subset (the shipped
    schemas do not rely on it for acceptance); every other keyword
    present is enforced.
    """
    if _root is None:
        _check_keywords(schema)
        _root = schema
    if not isinstance(schema, dict):
        raise ConformanceError("schema must be an object")
    errors: list[str] = []

    ref = schema.get("$ref")
    if ref is not None:
        prefix = "#/$defs/"
        if not ref.startswith(prefix):
            raise ConformanceError(f"unsupported $ref {ref!r}")
        target = (_root.get("$defs") or {}).get(ref[len(prefix):])
        if target is None:
            raise ConformanceError(f"dangling $ref {ref!r}")
        errors += validate_schema(document, target, _root=_root,
                                  _path=_path)

    if "const" in schema and document != schema["const"]:
        errors.append(f"{_path}: must equal {schema['const']!r}")
    if "enum" in schema and document not in schema["enum"]:
        errors.append(f"{_path}: {document!r} not in enum")
    if "not" in schema and not validate_schema(
            document, schema["not"], _root=_root, _path=_path):
        errors.append(f"{_path}: matches forbidden schema")
    for sub in schema.get("allOf", []):
        errors += validate_schema(document, sub, _root=_root,
                                  _path=_path)
    if "anyOf" in schema and all(
            validate_schema(document, sub, _root=_root, _path=_path)
            for sub in schema["anyOf"]):
        errors.append(f"{_path}: matches no anyOf branch")
    if "oneOf" in schema:
        matches = sum(
            1 for sub in schema["oneOf"]
            if not validate_schema(document, sub, _root=_root,
                                   _path=_path))
        if matches != 1:
            errors.append(
                f"{_path}: matches {matches} oneOf branches, want 1")

    type_name = schema.get("type")
    if type_name is not None:
        names = type_name if isinstance(type_name, list) \
            else [type_name]
        if not any(_type_ok(document, n) for n in names):
            errors.append(f"{_path}: expected type {type_name}")
            return errors  # deeper checks would only add noise

    if isinstance(document, dict):
        for key in schema.get("required", []):
            if key not in document:
                errors.append(f"{_path}: missing required {key!r}")
        props = schema.get("properties", {})
        for key, value in document.items():
            if key in props:
                errors += validate_schema(
                    value, props[key], _root=_root,
                    _path=f"{_path}.{key}")
            elif "additionalProperties" in schema:
                additional = schema["additionalProperties"]
                if additional is False:
                    errors.append(
                        f"{_path}: additional property {key!r}")
                elif isinstance(additional, dict):
                    errors += validate_schema(
                        value, additional, _root=_root,
                        _path=f"{_path}.{key}")
    if isinstance(document, list):
        if "minItems" in schema \
                and len(document) < schema["minItems"]:
            errors.append(f"{_path}: fewer than minItems")
        if schema.get("uniqueItems") and len(
                {json.dumps(v, sort_keys=True) for v in document}) \
                != len(document):
            errors.append(f"{_path}: items are not unique")
        if "items" in schema:
            for i, value in enumerate(document):
                errors += validate_schema(
                    value, schema["items"], _root=_root,
                    _path=f"{_path}[{i}]")
    if isinstance(document, str):
        if "minLength" in schema \
                and len(document) < schema["minLength"]:
            errors.append(f"{_path}: shorter than minLength")
        if "maxLength" in schema \
                and len(document) > schema["maxLength"]:
            errors.append(f"{_path}: longer than maxLength")
        if "pattern" in schema and not re.search(
                schema["pattern"], document):
            errors.append(f"{_path}: does not match pattern")
    if isinstance(document, (int, float)) \
            and not isinstance(document, bool):
        if "minimum" in schema and document < schema["minimum"]:
            errors.append(f"{_path}: below minimum")
        if "maximum" in schema and document > schema["maximum"]:
            errors.append(f"{_path}: above maximum")
        if "exclusiveMinimum" in schema \
                and document <= schema["exclusiveMinimum"]:
            errors.append(f"{_path}: not above exclusiveMinimum")
    return errors


# ------------------------------------------------------------ vector runner

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


def _valid(expect, actual: bool, detail: str = ""):
    want = expect.get("valid")
    if want is None:
        return False, "vector expect has no 'valid'"
    if bool(want) != bool(actual):
        return False, detail or f"expected valid={want}, got {actual}"
    return True, detail


def _run_one(vector, schemas) -> tuple[bool, str]:
    kind = vector.get("kind")
    inp = vector.get("input") or {}
    expect = vector.get("expect") or {}

    if kind == "canonical_json":
        canonical = _canonical(inp["value"]).decode()
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        ok = canonical == expect.get("canonical") \
            and digest == expect.get("sha256")
        return ok, "" if ok else f"canonical={canonical!r} sha256={digest}"

    if kind == "ed25519_sign":
        from . import ed25519
        seed = bytes.fromhex(inp["seed_hex"])
        message = bytes.fromhex(inp["message_hex"])
        public = ed25519.public_key(seed).hex()
        signature = ed25519.sign(seed, message).hex()
        ok = public == expect.get("public_key") \
            and signature == expect.get("signature")
        return ok, "" if ok else f"public={public} sig={signature}"

    if kind == "ed25519_verify":
        from . import ed25519
        try:
            actual = ed25519.verify(
                bytes.fromhex(inp["public_key"]),
                bytes.fromhex(inp["message_hex"]),
                bytes.fromhex(inp["signature"]))
        except Exception:
            actual = False
        return _valid(expect, actual)

    if kind == "schema":
        schema = schemas.get(inp["schema"])
        if schema is None:
            return False, f"unknown schema {inp['schema']!r}"
        errors = validate_schema(inp["document"], schema)
        return _valid(expect, not errors, "; ".join(errors[:3]))

    if kind == "mandate_compile":
        from .kernel import compile_mandate
        try:
            compile_mandate(copy.deepcopy(inp["spec"]),
                            now=inp.get("now"),
                            require_workspace=False)
            actual, detail = True, ""
        except Exception as e:
            actual, detail = False, str(e)
        ok, why = _valid(expect, actual, detail)
        if ok and expect.get("error_contains"):
            ok = expect["error_contains"] in detail
            why = detail
        return ok, why

    if kind == "attenuation":
        from .delegation import check_attenuation
        from .kernel import compile_mandate
        try:
            parent = compile_mandate(copy.deepcopy(inp["parent"]),
                                     now=inp.get("now"),
                                     require_workspace=False)
            child = compile_mandate(copy.deepcopy(inp["child"]),
                                    now=inp.get("now"),
                                    require_workspace=False)
            check_attenuation(parent, child)
            actual, detail = True, ""
        except Exception as e:
            actual, detail = False, str(e)
        return _valid(expect, actual, detail)

    if kind == "chain_verify":
        from .delegation import verify_chain
        problems = verify_chain(copy.deepcopy(inp["chain"]),
                                inp["trusted_root"],
                                now=inp.get("now"))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "revocation":
        from .delegation import RevocationRegistry
        registry = RevocationRegistry()
        registry._records = copy.deepcopy(inp["records"])
        record = registry.revocation_for(copy.deepcopy(inp["chain"]))
        return _valid(expect, record is not None,
                      "revoked" if record else "not revoked")

    if kind == "receipt_chain":
        from .anchor import verify_receipt_hash_chain
        problems = verify_receipt_hash_chain(
            copy.deepcopy(inp["receipts"]))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "checkpoint_verify":
        from .anchor import verify_checkpoint
        problems = verify_checkpoint(
            copy.deepcopy(inp["checkpoint"]),
            trusted_signers=inp.get("trusted_signers"),
            trusted_anchors=inp.get("trusted_anchors"),
            require_anchor=bool(inp.get("require_anchor")))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "anchored_receipts":
        from .anchor import verify_anchored_receipts
        problems = verify_anchored_receipts(
            copy.deepcopy(inp["receipts"]),
            copy.deepcopy(inp["checkpoint"]),
            trusted_signers=inp.get("trusted_signers"),
            trusted_anchors=inp.get("trusted_anchors"),
            require_anchor=bool(inp.get("require_anchor")))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "anchor_inclusion":
        from .anchor import verify_inclusion_proof
        problems = verify_inclusion_proof(
            copy.deepcopy(inp["proof"]),
            trusted_anchor_pk=inp["trusted_anchor"])
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "profile_validate":
        from .profiles import validate_profile
        errors = validate_profile(copy.deepcopy(inp["profile"]))
        return _valid(expect, not errors, "; ".join(errors[:3]))

    if kind == "profile_signature":
        from .profiles import verify_profile_signature
        actual = verify_profile_signature(
            copy.deepcopy(inp["profile"]))
        return _valid(expect, actual)

    if kind == "provider_verify":
        from .delegation import RevocationRegistry
        from .provider import ProviderVerifier
        cfg = inp["verifier"]
        registry = RevocationRegistry()
        registry._records = copy.deepcopy(cfg.get("revocations", []))
        reputation = None
        if cfg.get("reputation_score") is not None:
            score = cfg["reputation_score"]
            reputation = lambda subject, root: score  # noqa: E731
        verifier = ProviderVerifier(
            provider_id=cfg["provider_id"],
            provider_host=cfg["provider_host"],
            trusted_roots=cfg.get("trusted_roots", []),
            trusted_attestors=cfg.get("trusted_attestors", []),
            registry=registry, reputation=reputation,
            min_reputation=cfg.get("min_reputation", 0.0),
            trusted_checkpoint_signers=cfg.get(
                "trusted_checkpoint_signers", []),
            trusted_anchors=cfg.get("trusted_anchors", []),
            require_receipt_checkpoint=bool(
                cfg.get("require_receipt_checkpoint")))
        for i, step in enumerate(inp["steps"]):
            body = step.get("body_utf8")
            decision = verifier.verify(
                copy.deepcopy(step["token"]),
                action=copy.deepcopy(step["action"]),
                body=body.encode() if body is not None else None,
                now=step.get("now"))
            if decision.allowed != step["expect_allowed"]:
                return False, (f"step {i}: allowed="
                               f"{decision.allowed} "
                               f"reasons={decision.reasons}")
            if "expect_budget_remaining" in step and \
                    decision.budget_remaining_units \
                    != step["expect_budget_remaining"]:
                return False, (f"step {i}: remaining="
                               f"{decision.budget_remaining_units}")
        return True, ""

    if kind == "fee":
        from .commerce import fee_minor
        actual = fee_minor(inp["amount_minor"], inp["fee_bps"])
        ok = actual == expect.get("fee_minor")
        return ok, "" if ok else f"fee={actual}"

    if kind == "commerce_sequence":
        from .commerce import CommerceAuthorizer
        from .delegation import Identity, RevocationRegistry
        cfg = inp["authorizer"]
        registry = RevocationRegistry()
        registry._records = copy.deepcopy(cfg.get("revocations", []))
        authorizer = CommerceAuthorizer(
            identity=Identity.from_seed_hex(cfg["identity_seed_hex"]),
            trusted_roots=cfg.get("trusted_roots", []),
            registry=registry,
            fee_bps=cfg.get("fee_bps", 25),
            auth_ttl_seconds=cfg.get("auth_ttl_seconds", 300.0))
        auth_ids: dict[int, str] = {}
        for i, step in enumerate(inp["steps"]):
            op = step["op"]
            if op == "authorize":
                decision = authorizer.authorize(
                    copy.deepcopy(step["token"]), now=step.get("now"))
                if decision["allowed"] != step["expect_allowed"]:
                    return False, (f"step {i}: allowed="
                                   f"{decision['allowed']} "
                                   f"reasons={decision['reasons']}")
                if decision["allowed"]:
                    auth_ids[i] = decision["auth_id"]
                    if "expect_fee_minor" in step and \
                            decision["fee_minor"] \
                            != step["expect_fee_minor"]:
                        return False, f"step {i}: fee mismatch"
                    if "expect_idempotent_replay" in step and \
                            decision["idempotent_replay"] \
                            != step["expect_idempotent_replay"]:
                        return False, f"step {i}: replay flag mismatch"
            elif op in ("capture", "void"):
                auth_id = auth_ids.get(step["auth_from_step"])
                if auth_id is None:
                    return False, f"step {i}: no auth from step"
                if op == "capture":
                    result = authorizer.capture(
                        auth_id, merchant_id=step["merchant_id"],
                        merchant_receipt=copy.deepcopy(
                            step.get("merchant_receipt")),
                        now=step.get("now"))
                    actual = result["captured"]
                else:
                    result = authorizer.void(
                        auth_id, merchant_id=step["merchant_id"],
                        now=step.get("now"))
                    actual = result["voided"]
                if actual != step["expect_ok"]:
                    return False, f"step {i}: {op}={actual} {result}"
            else:
                return False, f"step {i}: unknown op {op!r}"
        return True, ""

    if kind == "authorization_verify":
        from .commerce import verify_authorization
        problems = verify_authorization(
            copy.deepcopy(inp["authorization"]),
            authorizer_pk=inp["authorizer_pk"],
            merchant_id=inp["merchant_id"],
            amount_minor=inp["amount_minor"],
            currency=inp["currency"], now=inp.get("now"))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    if kind == "evidence_bundle":
        from .commerce import verify_evidence_bundle
        problems = verify_evidence_bundle(
            copy.deepcopy(inp["bundle"]),
            trusted_root_pk=inp["trusted_root"],
            authorizer_pk=inp["authorizer_pk"],
            merchant_pk=inp.get("merchant_pk"))
        return _valid(expect, not problems, "; ".join(problems[:3]))

    return False, f"unknown vector kind {kind!r}"


def run_vectors(document: dict, schemas: dict) -> dict:
    """Run every vector; return {total, passed, failed, results}."""
    if document.get("schema") != CONFORMANCE_SCHEMA:
        raise ConformanceError(
            f"vector document schema must be {CONFORMANCE_SCHEMA}")
    results = []
    for vector in document.get("vectors", []):
        try:
            ok, detail = _run_one(vector, schemas)
        except Exception as e:  # a crashing vector is a failure
            ok, detail = False, f"runner error: {e!r}"
        results.append({"id": vector.get("id"),
                        "kind": vector.get("kind"),
                        "passed": ok, "detail": detail})
    passed = sum(1 for r in results if r["passed"])
    return {"total": len(results), "passed": passed,
            "failed": len(results) - passed, "results": results}


def load_spec_package(spec_dir) -> tuple[dict, dict]:
    """(vector document, {schema filename: schema}) from a spec dir."""
    spec_dir = Path(spec_dir)
    document = json.loads(
        (spec_dir / "conformance" / "vectors.json").read_text())
    schemas = {}
    for path in sorted((spec_dir / "schemas").glob("*.schema.json")):
        schemas[path.name] = json.loads(path.read_text())
    return document, schemas

run_conformance_vectors = run_vectors
