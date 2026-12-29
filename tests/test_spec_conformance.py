"""Spec standardization package: schemas + conformance vectors.

Pins three things: (1) the reference implementation passes every
conformance vector, (2) every shipped schema has positive and
negative schema vectors, (3) real documents the product emits
(bundled profile registry, example mandate) are schema-valid, so
the spec cannot drift away from the implementation silently.
"""

import json
import unittest
from pathlib import Path

from mandgrid.conformance import (ConformanceError, load_spec_package,
                                  run_vectors, validate_schema)
from mandgrid.profiles import PROFILES, registry_document

PRODUCT = Path(__file__).resolve().parents[1]
SPEC = PRODUCT.parent / "spec"


class SpecConformanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document, cls.schemas = load_spec_package(SPEC)
        cls.report = run_vectors(cls.document, cls.schemas)

    def test_all_vectors_pass(self):
        failures = [r for r in self.report["results"]
                    if not r["passed"]]
        self.assertEqual(failures, [])
        self.assertGreaterEqual(self.report["total"], 130)

    def test_vector_ids_unique_and_kinds_covered(self):
        ids = [v["id"] for v in self.document["vectors"]]
        self.assertEqual(len(ids), len(set(ids)))
        kinds = {v["kind"] for v in self.document["vectors"]}
        for required in ("canonical_json", "ed25519_sign",
                         "mandate_compile", "attenuation",
                         "chain_verify", "revocation",
                         "receipt_chain", "checkpoint_verify",
                         "anchored_receipts", "anchor_inclusion",
                         "profile_validate", "profile_signature",
                         "provider_verify", "commerce_sequence",
                         "evidence_bundle", "schema"):
            self.assertIn(required, kinds)

    def test_every_schema_has_positive_and_negative_vectors(self):
        schema_vectors = [v for v in self.document["vectors"]
                          if v["kind"] == "schema"]
        for name in self.schemas:
            outcomes = {v["expect"]["valid"] for v in schema_vectors
                        if v["input"]["schema"] == name}
            self.assertEqual(outcomes, {True, False},
                             f"{name} lacks pos/neg schema vectors")

    def test_schemas_use_only_supported_keywords(self):
        # validate_schema raises ConformanceError on unsupported
        # keywords before checking the document.
        for name, schema in self.schemas.items():
            with self.subTest(schema=name):
                validate_schema(None, schema)

    def test_unsupported_keyword_is_an_error_not_ignored(self):
        with self.assertRaises(ConformanceError):
            validate_schema({}, {"type": "object",
                                 "propertyNames": {"maxLength": 3}})

    def test_bundled_registry_is_schema_valid(self):
        errors = validate_schema(
            registry_document(),
            self.schemas["capability-registry.schema.json"])
        self.assertEqual(errors, [])
        for profile in PROFILES.values():
            errors = validate_schema(
                profile,
                self.schemas["capability-profile.schema.json"])
            self.assertEqual(errors, [], profile["id"])

    def test_example_mandate_is_schema_valid(self):
        example = json.loads(
            (PRODUCT / "examples" / "mandate.json").read_text())
        errors = validate_schema(
            example, self.schemas["mandate.schema.json"])
        self.assertEqual(errors, [])

    def test_schema_valid_is_not_semantically_valid(self):
        # An expired mandate is schema-valid but must not compile;
        # the two layers are pinned separately in the vectors.
        expired = {"workspace": "/workspace/project",
                   "expires_at": 1}
        self.assertEqual(validate_schema(
            expired, self.schemas["mandate.schema.json"]), [])


if __name__ == "__main__":
    unittest.main()
