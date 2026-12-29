// Conformance runner for the independent JS implementation.
// Usage: node src/conformance.mjs [path/to/vectors.json] [--all]
//
// Default runs the kinds this implementation claims (SPEC §11.2
// partial claim): canonical_json, ed25519_sign, ed25519_verify,
// mandate_compile, attenuation, chain_verify, receipt_chain,
// checkpoint_verify, anchored_receipts — plus bonus revocation and
// anchor_inclusion. Other kinds are reported as not implemented,
// never silently counted as passed. Exit code is non-zero if any
// claimed vector fails.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  parseJson, canonicalJson, sha256Hex,
  ed25519PublicKey, ed25519Sign, ed25519Verify,
  compileMandate, checkAttenuation, verifyChain, isRevoked,
  verifyReceiptChain, verifyCheckpoint, verifyAnchoredReceipts,
  verifyAnchorInclusion,
} from "./mandgrid.mjs";

const CORE_KINDS = new Set([
  "canonical_json", "ed25519_sign", "ed25519_verify",
  "mandate_compile", "attenuation", "chain_verify",
  "receipt_chain", "checkpoint_verify", "anchored_receipts",
]);
const BONUS_KINDS = new Set(["revocation", "anchor_inclusion"]);

function runVector(v) {
  const input = v.input;
  const expect = v.expect;
  switch (v.kind) {
    case "canonical_json": {
      const canonical = canonicalJson(input.value);
      return canonical === expect.canonical && sha256Hex(canonical) === expect.sha256;
    }
    case "ed25519_sign": {
      const message = Buffer.from(input.message_hex, "hex");
      return ed25519PublicKey(input.seed_hex) === expect.public_key
        && ed25519Sign(input.seed_hex, message) === expect.signature;
    }
    case "ed25519_verify": {
      const valid = ed25519Verify(
        input.public_key, Buffer.from(input.message_hex, "hex"), input.signature);
      return valid === expect.valid;
    }
    case "mandate_compile": {
      try {
        compileMandate(input.spec, Number(input.now));
        return expect.valid === true;
      } catch (e) {
        if (expect.valid) return false;
        if (expect.error_contains && !String(e.message).includes(expect.error_contains)) {
          return false;
        }
        return true;
      }
    }
    case "attenuation": {
      const valid = checkAttenuation(input.parent, input.child, Number(input.now));
      return valid === expect.valid;
    }
    case "chain_verify": {
      const valid = verifyChain(input.chain, input.trusted_root, Number(input.now));
      return valid === expect.valid;
    }
    case "revocation": {
      return isRevoked(input.chain, input.records) === expect.valid;
    }
    case "receipt_chain": {
      return verifyReceiptChain(input.receipts) === expect.valid;
    }
    case "checkpoint_verify": {
      const valid = verifyCheckpoint(input.checkpoint, {
        trustedSigners: input.trusted_signers,
        trustedAnchors: input.trusted_anchors,
        requireAnchor: input.require_anchor === true,
      });
      return valid === expect.valid;
    }
    case "anchored_receipts": {
      const valid = verifyAnchoredReceipts(input.receipts, input.checkpoint, {
        trustedSigners: input.trusted_signers,
      });
      return valid === expect.valid;
    }
    case "anchor_inclusion": {
      return verifyAnchorInclusion(input.proof, input.trusted_anchor) === expect.valid;
    }
    default:
      return null; // not implemented
  }
}

const here = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = process.argv[2]
  ?? path.join(here, "..", "..", "conformance", "vectors.json");
const doc = parseJson(fs.readFileSync(vectorsPath, "utf8"));

const byKind = new Map();
let corePass = 0, coreTotal = 0, bonusPass = 0, bonusTotal = 0;
const failures = [];
const notImplemented = new Map();

for (const v of doc.vectors) {
  const claimed = CORE_KINDS.has(v.kind) || BONUS_KINDS.has(v.kind);
  if (!claimed) {
    notImplemented.set(v.kind, (notImplemented.get(v.kind) ?? 0) + 1);
    continue;
  }
  let ok;
  try {
    ok = runVector(v);
  } catch (e) {
    ok = false;
    failures.push(`${v.id} (${v.kind}): threw ${e.message}`);
  }
  if (ok === null) {
    notImplemented.set(v.kind, (notImplemented.get(v.kind) ?? 0) + 1);
    continue;
  }
  const stat = byKind.get(v.kind) ?? { pass: 0, total: 0 };
  stat.total++;
  if (ok) stat.pass++;
  else if (!failures.some((f) => f.startsWith(v.id))) failures.push(`${v.id} (${v.kind})`);
  byKind.set(v.kind, stat);
  if (CORE_KINDS.has(v.kind)) { coreTotal++; if (ok) corePass++; }
  else { bonusTotal++; if (ok) bonusPass++; }
}

console.log(`vectors: ${vectorsPath}`);
for (const [kind, stat] of [...byKind.entries()].sort()) {
  console.log(`  ${kind.padEnd(20)} ${stat.pass}/${stat.total}`);
}
console.log(`core claimed kinds:  ${corePass}/${coreTotal}`);
console.log(`bonus kinds:         ${bonusPass}/${bonusTotal}`);
const niTotal = [...notImplemented.values()].reduce((a, b) => a + b, 0);
console.log(`not implemented:     ${niTotal} (${[...notImplemented.entries()]
  .map(([k, n]) => `${k} ${n}`).join(", ")})`);
console.log(`total vectors:       ${doc.vectors.length}`);
if (failures.length) {
  console.log("FAILURES:");
  for (const f of failures) console.log(`  ${f}`);
  process.exit(1);
}
