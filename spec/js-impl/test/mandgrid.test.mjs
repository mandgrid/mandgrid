// Edge cases beyond the conformance vectors, found while writing
// the independent implementation (iteration 21). Run: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  parseJson, canonicalJson, JsonNumber, pythonFloatRepr,
  compileMandate, checkAttenuation, verifyReceiptChain,
} from "../src/mandgrid.mjs";

test("canonical: int vs float lexeme is preserved by parseJson", () => {
  assert.equal(canonicalJson(parseJson('{"f":100.0,"n":100}')), '{"f":100.0,"n":100}');
  // JSON.parse loses the distinction — the central JS trap (SPEC §2.1).
  assert.equal(canonicalJson(JSON.parse('{"f":100.0}')), '{"f":100}');
  assert.equal(canonicalJson({ f: JsonNumber.fromFloat(100) }), '{"f":100.0}');
});

test("canonical: Python float repr boundaries", () => {
  const cases = [
    [100.0, "100.0"], [-0.0, "-0.0"], [1e15, "1000000000000000.0"],
    [1e16, "1e+16"], [0.0001, "0.0001"], [0.00001, "1e-05"],
    [1.23e-5, "1.23e-05"], [5e-324, "5e-324"], [0.1, "0.1"],
    [1893456000.125, "1893456000.125"], [1234560000.0, "1234560000.0"],
  ];
  for (const [x, expected] of cases) assert.equal(pythonFloatRepr(x), expected);
});

test("canonical: big integers survive via lexeme", () => {
  assert.equal(
    canonicalJson(parseJson("123456789012345678901234567890")),
    "123456789012345678901234567890");
  assert.equal(canonicalJson(parseJson("-0")), "0");
});

test("canonical: string escaping and code-point key order", () => {
  assert.equal(canonicalJson(parseJson('"\\u007f"')), '"\\u007f"');
  assert.equal(canonicalJson(parseJson('"\\ud83d\\ude00"')), '"\\ud83d\\ude00"');
  // U+1F600 sorts after U+FFFF by code point (UTF-16 unit order differs).
  assert.equal(
    canonicalJson(parseJson('{"\\ud83d\\ude00":1,"\\uffff":2,"z":3}')),
    '{"z":3,"\\uffff":2,"\\ud83d\\ude00":1}');
  assert.equal(canonicalJson(parseJson('{"b":1,"a":2,"a":3}')), '{"a":3,"b":1}');
});

test("parseJson rejects malformed input", () => {
  for (const bad of ['{"a":}', "[1,]", "01", '"\\x"', '{"a":1} extra', ""]) {
    assert.throws(() => parseJson(bad), SyntaxError, bad);
  }
});

const NOW = 1893456000;
test("mandate: defaults and expiry instant is still valid", () => {
  const c = compileMandate({ workspace: "/w", expires_at: NOW }, NOW);
  assert.equal(c.budgetCalls, 100n);
  assert.equal(c.expiresAt, NOW);
  assert.throws(() => compileMandate({ workspace: "/w", expires_at: NOW }, NOW + 0.001));
});

test("mandate: float budget is rejected, integer lexeme required", () => {
  const spec = parseJson('{"workspace":"/w","budget_calls":100.0}');
  assert.throws(() => compileMandate(spec, NOW));
});

test("attenuation: guard coverage needs whole reachable subtree", () => {
  const parent = {
    workspace: "/w", read_paths: ["."], secret_paths: ["secrets"],
    expires_at: NOW + 3600,
  };
  // Child keeps reach into secrets/ but only labels secrets/one.txt.
  const partial = {
    workspace: "/w", read_paths: ["."], secret_paths: ["secrets/one.txt"],
    expires_at: NOW + 60,
  };
  assert.equal(checkAttenuation(parent, partial, NOW), false);
  // Child narrows reach to exactly the labeled file: fine.
  const exact = {
    workspace: "/w", read_paths: ["secrets/one.txt"],
    secret_paths: ["secrets/one.txt"], expires_at: NOW + 60,
  };
  assert.equal(checkAttenuation(parent, exact, NOW), true);
  // Child drops reach into the secret area entirely: fine.
  const dropped = {
    workspace: "/w", read_paths: ["src"], expires_at: NOW + 60,
  };
  assert.equal(checkAttenuation(parent, dropped, NOW), true);
});

test("receipt chain: empty chain is a valid prefix", () => {
  assert.equal(verifyReceiptChain([]), true);
});
