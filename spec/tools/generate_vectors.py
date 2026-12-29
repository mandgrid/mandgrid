#!/usr/bin/env python3
"""Generate conformance/vectors.json deterministically.

Fixed seeds, fixed clock, deterministic nonce/id sources: re-running
this script must reproduce vectors.json byte-for-byte (a test pins
the vector count and the runner outcome, not the bytes, so an
intentional format change regenerates here and shows up in review).

Usage: PYTHONPATH=../../product/src python3 generate_vectors.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "product" / "src"))

from mandgrid import anchor as anchor_mod          # noqa: E402
from mandgrid import commerce as commerce_mod      # noqa: E402
from mandgrid import delegation as delegation_mod  # noqa: E402
from mandgrid import ed25519                       # noqa: E402
from mandgrid import kernel as kernel_mod          # noqa: E402
from mandgrid import provider as provider_mod      # noqa: E402
from mandgrid.anchor import AnchorLog, make_checkpoint  # noqa: E402
from mandgrid.commerce import (CommerceAuthorizer, fee_minor,  # noqa: E402
                               make_approval,
                               make_purchase_presentation)
from mandgrid.delegation import (Identity, RevocationRegistry,  # noqa: E402
                                 _canonical, issue_root)
from mandgrid.kernel import ReceiptChain           # noqa: E402
from mandgrid.profiles import PROFILES, registry_document, sign_profile  # noqa: E402
from mandgrid.provider import make_presentation    # noqa: E402

NOW = 1893456000.0  # 2030-01-01T00:00:00Z
WS = "/workspace/project"

# ---- deterministic environment -------------------------------------
_counter = [0]


def _det_urandom(n):
    _counter[0] += 1
    return hashlib.sha256(
        f"mandgrid-spec-{_counter[0]}".encode()).digest()[:n]


def _det_token_hex(n):
    return _det_urandom(n).hex()


os.urandom = _det_urandom
provider_mod._secrets.token_hex = _det_token_hex
commerce_mod._secrets.token_hex = _det_token_hex
delegation_mod.time.time = lambda: NOW
kernel_mod.time.time = lambda: NOW
# The spec workspace need not exist on the generating machine:
# chain verification compiles with require_workspace=False, and the
# generator does the same so vectors stay machine-independent.
_real_compile = delegation_mod.compile_mandate
delegation_mod.compile_mandate = (
    lambda spec, **kw: _real_compile(
        spec, require_workspace=False,
        **{k: v for k, v in kw.items() if k != "require_workspace"}))


def identity(byte):
    return Identity(bytes([byte]) * 32)


OWNER = identity(0x01)
AGENT = identity(0x02)
CHILD = identity(0x03)
ATTESTOR = identity(0x04)
ANCHOR = identity(0x05)
HOST_SIGNER = identity(0x06)
MERCHANT = identity(0x07)
AUTHORIZER = identity(0x08)
ATTACKER = identity(0x09)

ROOT_SPEC = {
    "schema": "mandgrid-mandate/1",
    "workspace": WS,
    "read_paths": ["src", "secrets"],
    "write_paths": ["out"],
    "secret_paths": ["secrets"],
    "protected_paths": [".github/workflows"],
    "hosts": ["api.example.com", "shop.example.com"],
    "commands": {"ls": {}, "git": {"allowed_arg_prefixes": ["status"]}},
    "expires_at": NOW + 86400,
    "budget_calls": 100,
    "host_budgets": {"api.example.com": 5},
    "env": {"LANG": "C.UTF-8"},
    "mcp_servers": ["github"],
    "mcp_tools": {"github": ["list_issues"]},
    "spend": {
        "currency": "USD", "total_minor": 50000,
        "per_transaction_minor": 20000,
        "approval_threshold_minor": 10000,
        "merchants": ["shop.example"],
        "categories": ["books", "tools"],
        "category_limits_minor": {"books": 30000},
    },
}
CHILD_SPEC = {
    "workspace": WS,
    "read_paths": ["src"],
    "write_paths": ["out"],
    "hosts": ["api.example.com"],
    "commands": {"ls": {}},
    "expires_at": NOW + 43200,
    "budget_calls": 10,
    "host_budgets": {"api.example.com": 3},
    "mcp_servers": ["github"],
    "mcp_tools": {"github": ["list_issues"]},
    "spend": {
        "currency": "USD", "total_minor": 20000,
        "per_transaction_minor": 10000,
        "approval_threshold_minor": 5000,
        "merchants": ["shop.example"],
        "categories": ["books"],
        "category_limits_minor": {"books": 15000},
    },
}

vectors = []


def add(vid, kind, description, inp, expect):
    vectors.append({"id": vid, "kind": kind,
                    "description": description,
                    "input": inp, "expect": expect})


def mut(doc, fn):
    doc = copy.deepcopy(doc)
    fn(doc)
    return doc


# ---- canonical JSON + Ed25519 ---------------------------------------
for vid, value in [
        ("canon-01", {"b": 1, "a": [True, None, "x"]}),
        ("canon-02", {"nested": {"z": 1.5, "a": "é/鍵"}}),
        ("canon-03", {"ts": 1893456000.125, "n": 100, "f": 100.0}),
        ("canon-04", ["a\"b", "c\\d", "e\nf", ""])]:
    canonical = _canonical(value).decode()
    add(vid, "canonical_json",
        "Canonical encoding (SPEC.md 2.1): sorted keys, compact "
        "separators, ASCII-escaped strings, Python float repr.",
        {"value": value},
        {"canonical": canonical,
         "sha256": hashlib.sha256(canonical.encode()).hexdigest()})

_seed = bytes([0x2A]) * 32
add("ed25519-01", "ed25519_sign",
    "Deterministic Ed25519 (RFC 8032) signing: fixed seed, empty "
    "message. Implementations must reproduce public key and "
    "signature byte-for-byte.",
    {"seed_hex": _seed.hex(), "message_hex": ""},
    {"public_key": ed25519.public_key(_seed).hex(),
     "signature": ed25519.sign(_seed, b"").hex()})
RFC = {"public": ed25519.public_key(_seed).hex(),
       "signature": ed25519.sign(_seed, b"").hex()}
add("ed25519-02", "ed25519_verify", "Valid signature verifies.",
    {"public_key": RFC["public"], "message_hex": "",
     "signature": RFC["signature"]}, {"valid": True})
add("ed25519-03", "ed25519_verify",
    "Signature over a different message is rejected.",
    {"public_key": RFC["public"], "message_hex": "00",
     "signature": RFC["signature"]}, {"valid": False})
add("ed25519-04", "ed25519_verify",
    "Truncated signature is rejected, not an exception.",
    {"public_key": RFC["public"], "message_hex": "",
     "signature": RFC["signature"][:64]}, {"valid": False})

# ---- mandate compilation ---------------------------------------------
def mandate_vector(vid, description, spec, valid, error=None):
    expect = {"valid": valid}
    if error:
        expect["error_contains"] = error
    add(vid, "mandate_compile", description,
        {"spec": spec, "now": NOW}, expect)


mandate_vector("mandate-01", "Full root mandate compiles.",
               ROOT_SPEC, True)
mandate_vector("mandate-02", "Minimal mandate: defaults apply.",
               {"workspace": WS}, True)
mandate_vector("mandate-03", "Unknown top-level key is ignored "
               "(forward compatibility).",
               {**ROOT_SPEC, "future_grant": ["everything"]}, True)
mandate_vector("mandate-04", "Unknown mandate schema version is "
               "rejected, never silently compiled.",
               {**ROOT_SPEC, "schema": "mandgrid-mandate/2"}, False,
               "unsupported mandate schema")
mandate_vector("mandate-05", "Wildcard host is rejected.",
               {**ROOT_SPEC, "hosts": ["*.example.com"]}, False)
mandate_vector("mandate-06", "Secret path outside read paths is "
               "rejected.",
               {**ROOT_SPEC, "read_paths": ["src"]}, False,
               "not under any read_path")
mandate_vector("mandate-07", "Expired mandate is rejected.",
               {**ROOT_SPEC, "expires_at": NOW - 1}, False)
mandate_vector("mandate-08", "host_budgets for an ungranted host "
               "is rejected.",
               {**ROOT_SPEC, "host_budgets": {"other.example": 1}},
               False)
mandate_vector("mandate-09", "mcp_tools as a bare string is "
               "rejected (would mint per-character grants).",
               {**ROOT_SPEC, "mcp_tools": {"github": "list_issues"}},
               False)
mandate_vector("mandate-10", "Command name with a slash is rejected.",
               {**ROOT_SPEC, "commands": {"/bin/ls": {}}}, False)
mandate_vector("mandate-11", "agent_config escaping home is rejected.",
               {**ROOT_SPEC, "agent_config": ["../.ssh"]}, False)
mandate_vector("mandate-12", "Spend: unknown key is rejected "
               "(money fields fail closed).",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"overdraft": True})), False, "unknown keys")
mandate_vector("mandate-13", "Spend: float amount is rejected; "
               "money is integer minor units.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"total_minor": 500.0})), False)
mandate_vector("mandate-14", "Spend: boolean amount is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"total_minor": True})), False)
mandate_vector("mandate-15", "Spend: per-transaction cap above "
               "total is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"per_transaction_minor": 60000})), False)
mandate_vector("mandate-16", "Spend: approval threshold above "
               "per-transaction cap is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"approval_threshold_minor": 30000})), False)
mandate_vector("mandate-17", "Spend: empty merchant allowlist is "
               "rejected (no implicit anywhere).",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"merchants": []})), False)
mandate_vector("mandate-18", "Spend: wildcard merchant is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"merchants": ["*"]})), False)
mandate_vector("mandate-19", "Spend: sublimit for a category "
               "outside the allowlist is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"category_limits_minor": {"travel": 100}})), False)
mandate_vector("mandate-20", "Spend: lowercase currency is rejected.",
               mut(ROOT_SPEC, lambda s: s["spend"].update(
                   {"currency": "usd"})), False)

# ---- attenuation -------------------------------------------------------
def attenuation_vector(vid, description, child, valid,
                       parent=ROOT_SPEC):
    add(vid, "attenuation", description,
        {"parent": parent, "child": child, "now": NOW},
        {"valid": valid})


attenuation_vector("atten-01", "Narrower child is accepted.",
                   CHILD_SPEC, True)
attenuation_vector("atten-02", "Widening hosts is rejected.",
                   {**CHILD_SPEC, "hosts": ["api.example.com",
                                            "evil.example"]}, False)
attenuation_vector("atten-03", "Dropping secret coverage while "
                   "keeping reach is widening.",
                   {**CHILD_SPEC, "read_paths": ["."]}, False)
attenuation_vector("atten-04", "Dropping protected coverage while "
                   "keeping write reach is widening.",
                   {**CHILD_SPEC, "write_paths": ["."]}, False)
attenuation_vector("atten-05", "New command is widening.",
                   {**CHILD_SPEC, "commands": {"ls": {}, "rm": {}}},
                   False)
attenuation_vector("atten-06", "Dropping arg prefixes is widening.",
                   {**CHILD_SPEC,
                    "commands": {"git": {}}}, False)
attenuation_vector("atten-07", "Narrower arg prefix is accepted.",
                   {**CHILD_SPEC, "commands": {
                       "git": {"allowed_arg_prefixes": ["status"]}}},
                   True)
attenuation_vector("atten-08", "Ungranted env is widening.",
                   {**CHILD_SPEC, "env": {"TOKEN": "x"}}, False)
attenuation_vector("atten-09", "Extending expiry is widening.",
                   {**CHILD_SPEC, "expires_at": NOW + 90000}, False)
attenuation_vector("atten-10", "Exceeding call budget is widening.",
                   {**CHILD_SPEC, "budget_calls": 101}, False)
attenuation_vector("atten-11", "Inventing spend the parent lacks "
                   "is widening.",
                   CHILD_SPEC, False,
                   parent={k: v for k, v in ROOT_SPEC.items()
                           if k != "spend"})
attenuation_vector("atten-12", "Dropping spend entirely narrows.",
                   {k: v for k, v in CHILD_SPEC.items()
                    if k != "spend"}, True)
attenuation_vector("atten-13", "Raising the autonomous approval "
                   "threshold is widening; lowering narrows.",
                   mut(CHILD_SPEC, lambda s: s["spend"].update(
                       {"approval_threshold_minor": 10001})), False)
attenuation_vector("atten-14", "Dropping a parent sublimit while "
                   "keeping the category is widening.",
                   mut(CHILD_SPEC, lambda s: s["spend"].pop(
                       "category_limits_minor")), False)
attenuation_vector("atten-15", "Widening mcp_tools is rejected.",
                   {**CHILD_SPEC,
                    "mcp_tools": {"github": ["list_issues",
                                             "delete_repo"]}}, False)
attenuation_vector("atten-16", "Changing workspace is rejected.",
                   {**CHILD_SPEC, "workspace": "/workspace/other"},
                   False)

# ---- delegation chain --------------------------------------------------
root = issue_root(copy.deepcopy(ROOT_SPEC), issuer=OWNER, subject=AGENT)
child = root.delegate(copy.deepcopy(CHILD_SPEC), issuer=AGENT,
                      subject=CHILD)
CHAIN = child.chain
OWNER_PK = OWNER.public_key_hex


def chain_vector(vid, description, chain, valid, root_pk=OWNER_PK,
                 now=NOW + 60):
    add(vid, "chain_verify", description,
        {"chain": chain, "trusted_root": root_pk, "now": now},
        {"valid": valid})


chain_vector("chain-01", "Root+child chain verifies from public "
             "keys only.", CHAIN, True)
chain_vector("chain-02", "Root-only chain verifies.", CHAIN[:1], True)
chain_vector("chain-03", "Untrusted root is rejected.", CHAIN, False,
             root_pk=ATTACKER.public_key_hex)
chain_vector("chain-04", "Tampered leaf spec breaks the signature.",
             mut(CHAIN, lambda c: c[1]["spec"].update(
                 {"budget_calls": 9999})), False)
chain_vector("chain-05", "Tampered issuer breaks linkage/signature.",
             mut(CHAIN, lambda c: c[1].update(
                 {"issuer": ATTACKER.public_key_hex})), False)
chain_vector("chain-06", "Unknown link version is rejected.",
             mut(CHAIN, lambda c: c[0].update({"v": 2})), False)
chain_vector("chain-07", "Expired leaf is rejected at verify time.",
             CHAIN, False, now=NOW + 50000)
# Hand-signed widening link: holder signs a child wider than parent.
_wide_spec = {**CHILD_SPEC, "hosts": ["api.example.com",
                                      "evil.example"]}
_wide_body = {"v": 1, "mandate_id": "ab" * 32, "spec": _wide_spec,
              "issuer": AGENT.public_key_hex,
              "subject": CHILD.public_key_hex,
              "parent_id": CHAIN[0]["mandate_id"],
              "issued_at": NOW}
_wide_link = {**_wide_body,
              "signature": AGENT.sign(_canonical(_wide_body)).hex()}
chain_vector("chain-08", "Correctly signed widening link still "
             "fails attenuation re-check.",
             [CHAIN[0], _wide_link], False)
# Non-holder delegation: attacker signs a link under the root.
_forged_body = {**_wide_body, "spec": CHILD_SPEC,
                "issuer": ATTACKER.public_key_hex}
_forged_link = {**_forged_body, "signature": ATTACKER.sign(
    _canonical(_forged_body)).hex()}
chain_vector("chain-09", "Link signed by a non-holder is rejected.",
             [CHAIN[0], _forged_link], False)

# ---- revocation ---------------------------------------------------------
registry = RevocationRegistry()
revoke_child = registry.revoke(child.mandate_id, by=AGENT,
                               reason="spec vector")
revoke_root = RevocationRegistry().revoke(root.mandate_id, by=OWNER,
                                          reason="spec vector")
revoke_forged = RevocationRegistry().revoke(child.mandate_id,
                                            by=ATTACKER,
                                            reason="forged")
add("revoke-01", "revocation",
    "Issuer revocation of the leaf is honored.",
    {"chain": CHAIN, "records": [revoke_child]}, {"valid": True})
add("revoke-02", "revocation",
    "Ancestor revocation kills the subtree.",
    {"chain": CHAIN, "records": [revoke_root]}, {"valid": True})
add("revoke-03", "revocation",
    "Revocation by an unauthorized key is inert.",
    {"chain": CHAIN, "records": [revoke_forged]}, {"valid": False})
add("revoke-04", "revocation",
    "Tampered revocation record is inert.",
    {"chain": CHAIN,
     "records": [mut(revoke_child,
                     lambda r: r.update({"reason": "edited"}))]},
    {"valid": False})
add("revoke-05", "revocation", "No records: not revoked.",
    {"chain": CHAIN, "records": []}, {"valid": False})

# ---- receipts + checkpoint + anchor ------------------------------------
receipts_chain = ReceiptChain(bytes([0x0B]) * 32)
receipts_chain.default_meta = {"mandate_id": child.mandate_id,
                               "chain_hash": child.chain_hash,
                               "depth": 2}
receipts_chain.append(tool="delegation", detail="mandate depth 2",
                      decision="executed", reason="chain issued",
                      usage={"exec_seconds": 0.0, "tool_calls": 0,
                             "verifications": 1},
                      meta={"mandate_id": child.mandate_id,
                            "chain_hash": child.chain_hash, "depth": 2,
                            "chain": CHAIN})
receipts_chain.append(tool="read_file", detail="src/app.py",
                      decision="executed", reason="within mandate",
                      labels=[])
receipts_chain.append(tool="http_post",
                      detail="https://api.example.com/v1/orders",
                      decision="refused",
                      reason="secret-labeled data cannot reach sink",
                      labels=["secret"])
RECEIPTS = receipts_chain.receipts

add("receipt-01", "receipt_chain",
    "Hash chain verifies without the HMAC key.",
    {"receipts": RECEIPTS}, {"valid": True})
add("receipt-02", "receipt_chain", "Edited detail breaks the hash.",
    {"receipts": mut(RECEIPTS,
                     lambda r: r[1].update({"detail": "src/evil.py"}))},
    {"valid": False})
add("receipt-03", "receipt_chain", "Reordering breaks seq/prev_hash.",
    {"receipts": [RECEIPTS[0], RECEIPTS[2], RECEIPTS[1]]},
    {"valid": False})
add("receipt-04", "receipt_chain",
    "A truncated prefix is still a valid hash chain (truncation is "
    "caught by the checkpoint, receipt-06).",
    {"receipts": RECEIPTS[:2]}, {"valid": True})

checkpoint = make_checkpoint(
    RECEIPTS, signer=HOST_SIGNER, subject_pk=CHILD.public_key_hex,
    mandate_id=child.mandate_id, chain_hash=child.chain_hash,
    root_issuer_pk=OWNER_PK, now=NOW + 120)
anchor_log = AnchorLog(anchor=ANCHOR)
anchor_entry = anchor_log.append(checkpoint, now=NOW + 180)
anchored_checkpoint = anchor_entry["checkpoint"]
inclusion = anchor_log.inclusion_proof(checkpoint["checkpoint_hash"])

add("checkpoint-01", "checkpoint_verify",
    "Checkpoint verifies under the pinned signer.",
    {"checkpoint": checkpoint,
     "trusted_signers": [HOST_SIGNER.public_key_hex]},
    {"valid": True})
add("checkpoint-02", "checkpoint_verify",
    "Checkpoint from an unpinned signer is rejected.",
    {"checkpoint": checkpoint,
     "trusted_signers": [ATTACKER.public_key_hex]}, {"valid": False})
add("checkpoint-03", "checkpoint_verify",
    "Tampered length breaks checkpoint_hash and signature.",
    {"checkpoint": mut(checkpoint,
                       lambda c: c.update({"length": 99}))},
    {"valid": False})
add("checkpoint-04", "checkpoint_verify",
    "Anchor countersignature verifies when required.",
    {"checkpoint": anchored_checkpoint,
     "trusted_signers": [HOST_SIGNER.public_key_hex],
     "trusted_anchors": [ANCHOR.public_key_hex],
     "require_anchor": True}, {"valid": True})
add("checkpoint-05", "checkpoint_verify",
    "Missing anchor countersignature fails require_anchor.",
    {"checkpoint": checkpoint, "require_anchor": True},
    {"valid": False})
add("receipt-05", "anchored_receipts",
    "Receipts match the checkpoint commitment.",
    {"receipts": RECEIPTS, "checkpoint": checkpoint,
     "trusted_signers": [HOST_SIGNER.public_key_hex]},
    {"valid": True})
add("receipt-06", "anchored_receipts",
    "Truncation below checkpoint length is detected.",
    {"receipts": RECEIPTS[:2], "checkpoint": checkpoint,
     "trusted_signers": [HOST_SIGNER.public_key_hex]},
    {"valid": False})
add("anchor-01", "anchor_inclusion",
    "Inclusion proof verifies under the pinned anchor.",
    {"proof": inclusion, "trusted_anchor": ANCHOR.public_key_hex},
    {"valid": True})
add("anchor-02", "anchor_inclusion",
    "Inclusion proof under the wrong anchor is rejected.",
    {"proof": inclusion,
     "trusted_anchor": ATTACKER.public_key_hex}, {"valid": False})
add("anchor-03", "anchor_inclusion",
    "Tampered log head is rejected.",
    {"proof": mut(inclusion, lambda p: p["log_head"].update(
        {"length": 99})),
     "trusted_anchor": ANCHOR.public_key_hex}, {"valid": False})

# ---- capability profiles ------------------------------------------------
profile = sign_profile(copy.deepcopy(PROFILES["mcp/github"]), OWNER)
add("profile-01", "profile_validate",
    "Bundled signed profile validates.",
    {"profile": profile}, {"valid": True})
add("profile-02", "profile_signature",
    "Profile signature verifies; digest binds the body.",
    {"profile": profile}, {"valid": True})
add("profile-03", "profile_signature",
    "Tampered host list breaks the profile signature.",
    {"profile": mut(profile, lambda p: p["capabilities"].update(
        {"hosts": ["evil.example"]}))}, {"valid": False})
add("profile-04", "profile_validate",
    "Wildcard host in a profile is rejected.",
    {"profile": mut(profile, lambda p: p["capabilities"].update(
        {"hosts": ["*.github.com"]}))}, {"valid": False})
add("profile-05", "profile_validate",
    "network=exact_hosts with no hosts is a false claim.",
    {"profile": mut(profile, lambda p: p["capabilities"].update(
        {"hosts": []}))}, {"valid": False})
add("profile-06", "profile_validate",
    "live_verified without method/verified_at is a false claim.",
    {"profile": mut(profile, lambda p: p["verification"].update(
        {"status": "live_verified", "method": None,
         "verified_at": None}))}, {"valid": False})
add("profile-07", "profile_validate",
    "Unknown tool risk class is rejected.",
    {"profile": mut(profile, lambda p: p["capabilities"]["tools"]
                    .append({"name": "x", "risk": "safe"}))},
    {"valid": False})

# ---- provider presentations ---------------------------------------------
ACTION = {"kind": "http", "method": "POST", "path": "/v1/orders"}
BODY = b'{"item": 1}'
token_chain = make_presentation(
    child, subject=CHILD, provider_id="api.example",
    provider_host="api.example.com", action=ACTION, body=BODY,
    receipt_checkpoint=checkpoint, now=NOW + 240)
token_chain_2 = make_presentation(
    child, subject=CHILD, provider_id="api.example",
    provider_host="api.example.com", action=ACTION, body=BODY,
    now=NOW + 241)
token_attested = make_presentation(
    child, subject=CHILD, provider_id="api.example",
    provider_host="api.example.com", action=ACTION, body=BODY,
    attestor=ATTESTOR, ttl_seconds=60, now=NOW + 242)
VERIFIER = {"provider_id": "api.example",
            "provider_host": "api.example.com",
            "trusted_roots": [OWNER_PK],
            "trusted_attestors": [ATTESTOR.public_key_hex],
            "trusted_checkpoint_signers":
                [HOST_SIGNER.public_key_hex]}


def provider_vector(vid, description, steps, verifier=None):
    add(vid, "provider_verify", description,
        {"verifier": verifier or VERIFIER, "steps": steps},
        {"valid": True})


def step(token, allowed, now=NOW + 300, action=ACTION, body='{"item": 1}',
         remaining=None):
    s = {"token": token, "action": action, "body_utf8": body,
         "now": now, "expect_allowed": allowed}
    if remaining is not None:
        s["expect_budget_remaining"] = remaining
    return s


provider_vector("provider-01",
                "Chain-mode presentation with checkpoint is "
                "allowed; budget cap is min(host, calls)=3.",
                [step(token_chain, True, remaining=2)])
provider_vector("provider-02", "Replay of the same nonce is denied.",
                [step(token_chain, True), step(token_chain, False)])
provider_vector("provider-03",
                "Budget ledger: 3 units pass, the 4th is denied.",
                [step(make_presentation(
                    child, subject=CHILD, provider_id="api.example",
                    provider_host="api.example.com", action=ACTION,
                    body=BODY, now=NOW + 250 + i), True)
                 for i in range(3)]
                + [step(token_chain_2, False)])
provider_vector("provider-04", "Body substitution is denied "
                "(request_hash binding).",
                [step(token_chain, False, body='{"item": 2}')])
provider_vector("provider-05", "Action substitution is denied.",
                [step(token_chain, False,
                      action={"kind": "http", "method": "DELETE",
                              "path": "/v1/orders"})])
provider_vector("provider-06", "Expired presentation is denied.",
                [step(token_chain, False, now=NOW + 10000)])
provider_vector("provider-07",
                "Presentation for another provider is denied.",
                [step(token_chain, False)],
                verifier={**VERIFIER, "provider_id": "other.example"})
provider_vector("provider-08",
                "Attested mode verifies with minimal claims.",
                [step(token_attested, True, remaining=2)])
provider_vector("provider-09",
                "Attested mode from an untrusted attestor is denied.",
                [step(token_attested, False)],
                verifier={**VERIFIER,
                          "trusted_attestors":
                              [ATTACKER.public_key_hex]})
# Hand-signed inflated budget claim (presenter signs correctly).
_inflated = copy.deepcopy(token_chain)
_inflated["claims"]["budget_cap_units"] = 9999
_inflated_body = {k: v for k, v in _inflated.items()
                  if k != "signature"}
_inflated["signature"] = CHILD.sign(_canonical(_inflated_body)).hex()
provider_vector("provider-10",
                "Hand-signed inflated budget claim is denied "
                "against the leaf mandate.",
                [step(_inflated, False)])
provider_vector("provider-11",
                "Revoked leaf is denied per-request.",
                [step(token_chain_2, False)],
                verifier={**VERIFIER, "revocations": [revoke_child]})
provider_vector("provider-12",
                "Reputation floor denies below-floor subjects.",
                [step(token_chain_2, False)],
                verifier={**VERIFIER, "reputation_score": 0.1,
                          "min_reputation": 0.5})
provider_vector("provider-13",
                "require_receipt_checkpoint denies checkpoint-less "
                "presentations.",
                [step(token_chain_2, False)],
                verifier={**VERIFIER,
                          "require_receipt_checkpoint": True})

# ---- commerce -------------------------------------------------------------
for vid, amount, bps in [("fee-01", 10000, 25), ("fee-02", 100, 25),
                         ("fee-03", 999999, 50), ("fee-04", 1, 10)]:
    add(vid, "fee", "Fee = max(1, ceil(amount*bps/10000)), "
        "merchant-paid.", {"amount_minor": amount, "fee_bps": bps},
        {"fee_minor": fee_minor(amount, bps)})

purchase = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=4000, currency="USD",
    idempotency_key="order-1", description="spec vector",
    now=NOW + 400)
purchase_retry = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=4000, currency="USD",
    idempotency_key="order-1", description="spec vector",
    now=NOW + 401)
purchase_conflict = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=4001, currency="USD",
    idempotency_key="order-1", description="spec vector",
    now=NOW + 402)
approval = make_approval(
    OWNER, mandate_id=child.mandate_id, merchant_id="shop.example",
    category="books", amount_minor=9000, currency="USD",
    idempotency_key="order-2", now=NOW + 403)
purchase_big = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=9000, currency="USD",
    idempotency_key="order-2", approval=approval, now=NOW + 404)
bad_approval = make_approval(
    AGENT, mandate_id=child.mandate_id, merchant_id="shop.example",
    category="books", amount_minor=9000, currency="USD",
    idempotency_key="order-3", now=NOW + 405)
purchase_bad_approval = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=9000, currency="USD",
    idempotency_key="order-3", approval=bad_approval, now=NOW + 406)
AUTHORIZER_CFG = {"identity_seed_hex": bytes([0x08]).hex() * 32,
                  "trusted_roots": [OWNER_PK], "fee_bps": 25}


def commerce_vector(vid, description, steps, cfg=None):
    add(vid, "commerce_sequence", description,
        {"authorizer": cfg or AUTHORIZER_CFG, "steps": steps},
        {"valid": True})


def auth_step(token, allowed, now, fee=None, replay=None):
    s = {"op": "authorize", "token": token, "now": now,
         "expect_allowed": allowed}
    if fee is not None:
        s["expect_fee_minor"] = fee
    if replay is not None:
        s["expect_idempotent_replay"] = replay
    return s


commerce_vector("commerce-01",
                "Authorize within mandate; fee at 25bps.",
                [auth_step(purchase, True, NOW + 430, fee=10,
                           replay=False)])
commerce_vector("commerce-02",
                "Exact presentation replay is denied; fresh "
                "presentation with same idempotency key returns "
                "the existing authorization.",
                [auth_step(purchase, True, NOW + 430),
                 auth_step(purchase, False, NOW + 431),
                 auth_step(purchase_retry, True, NOW + 432,
                           replay=True)])
commerce_vector("commerce-03",
                "Idempotency key reused for a different purchase "
                "is a conflict.",
                [auth_step(purchase, True, NOW + 430),
                 auth_step(purchase_conflict, False, NOW + 431)])
commerce_vector("commerce-04",
                "Above-threshold purchase with root-owner approval "
                "is authorized.",
                [auth_step(purchase_big, True, NOW + 430, fee=23)])
commerce_vector("commerce-05",
                "Parent-agent approval is not owner approval.",
                [auth_step(purchase_bad_approval, False, NOW + 430)])
commerce_vector("commerce-06",
                "Capture settles; second capture is idempotent; "
                "void after capture is denied.",
                [auth_step(purchase, True, NOW + 430),
                 {"op": "capture", "auth_from_step": 0,
                  "merchant_id": "shop.example", "now": NOW + 440,
                  "expect_ok": True},
                 {"op": "capture", "auth_from_step": 0,
                  "merchant_id": "shop.example", "now": NOW + 441,
                  "expect_ok": True},
                 {"op": "void", "auth_from_step": 0,
                  "merchant_id": "shop.example", "now": NOW + 442,
                  "expect_ok": False}])
commerce_vector("commerce-07",
                "Void releases the reservation; capture after void "
                "is denied.",
                [auth_step(purchase, True, NOW + 430),
                 {"op": "void", "auth_from_step": 0,
                  "merchant_id": "shop.example", "now": NOW + 440,
                  "expect_ok": True},
                 {"op": "capture", "auth_from_step": 0,
                  "merchant_id": "shop.example", "now": NOW + 441,
                  "expect_ok": False}])
commerce_vector("commerce-08",
                "Revoked mandate cannot spend.",
                [auth_step(purchase, False, NOW + 430)],
                cfg={**AUTHORIZER_CFG, "revocations": [revoke_child]})
# Cap exhaustion across siblings is covered by the unit tests; the
# vector pins the leaf+ancestor ledger with repeated purchases.
_cap_steps = []
for i in range(5):
    tok = make_purchase_presentation(
        child, subject=CHILD, merchant_id="shop.example",
        category="books", amount_minor=3000, currency="USD",
        idempotency_key=f"cap-{i}", now=NOW + 600 + i)
    # child books sublimit 15000: five 3000 purchases fill it.
    _cap_steps.append(auth_step(tok, True, NOW + 630 + i))
_over = make_purchase_presentation(
    child, subject=CHILD, merchant_id="shop.example",
    category="books", amount_minor=1, currency="USD",
    idempotency_key="cap-over", now=NOW + 610)
_cap_steps.append(auth_step(_over, False, NOW + 640))
commerce_vector("commerce-09",
                "Ledger cap: purchases fill the child category "
                "sublimit exactly; the next minor unit is denied.",
                _cap_steps)

# Evidence bundle built through a real authorizer + merchant receipt.
_authorizer = CommerceAuthorizer(identity=AUTHORIZER,
                                 trusted_roots=[OWNER_PK], fee_bps=25)
_decision = _authorizer.authorize(copy.deepcopy(purchase), now=NOW + 450)
_authorization = _decision["authorization"]
_receipt_body = {"v": 1, "order_id": "ord-spec0001",
                 "merchant_id": "shop.example",
                 "auth_id": _authorization["auth_id"],
                 "amount_minor": 4000, "currency": "USD",
                 "category": "books", "description": "spec vector",
                 "issued_at": NOW + 460}
_merchant_receipt = {**_receipt_body,
                     "signature": MERCHANT.sign(
                         _canonical(_receipt_body)).hex()}
_capture = _authorizer.capture(_authorization["auth_id"],
                               merchant_id="shop.example",
                               merchant_receipt=_merchant_receipt,
                               now=NOW + 470)
BUNDLE = {"chain": CHAIN, "presentation": purchase,
          "authorization": _authorization,
          "merchant_receipt": _merchant_receipt,
          "settlement": _capture["settlement"]}

add("commerce-10", "authorization_verify",
    "Merchant verifies the authorizer-signed authorization.",
    {"authorization": _authorization,
     "authorizer_pk": AUTHORIZER.public_key_hex,
     "merchant_id": "shop.example", "amount_minor": 4000,
     "currency": "USD", "now": NOW + 700}, {"valid": True})
add("commerce-11", "authorization_verify",
    "Authorization for a different amount is rejected.",
    {"authorization": _authorization,
     "authorizer_pk": AUTHORIZER.public_key_hex,
     "merchant_id": "shop.example", "amount_minor": 4001,
     "currency": "USD", "now": NOW + 700}, {"valid": False})
add("evidence-01", "evidence_bundle",
    "Full bundle verifies from public keys only.",
    {"bundle": BUNDLE, "trusted_root": OWNER_PK,
     "authorizer_pk": AUTHORIZER.public_key_hex,
     "merchant_pk": MERCHANT.public_key_hex}, {"valid": True})
add("evidence-02", "evidence_bundle",
    "Tampered settlement amount is detected.",
    {"bundle": mut(BUNDLE, lambda b: b["settlement"].update(
        {"amount_minor": 1})),
     "trusted_root": OWNER_PK,
     "authorizer_pk": AUTHORIZER.public_key_hex,
     "merchant_pk": MERCHANT.public_key_hex}, {"valid": False})
add("evidence-03", "evidence_bundle",
    "Tampered intent amount is detected.",
    {"bundle": mut(BUNDLE, lambda b: b["presentation"]["intent"]
                   .update({"amount_minor": 1})),
     "trusted_root": OWNER_PK,
     "authorizer_pk": AUTHORIZER.public_key_hex,
     "merchant_pk": MERCHANT.public_key_hex}, {"valid": False})
add("evidence-04", "evidence_bundle",
    "Bundle under an untrusted root is rejected.",
    {"bundle": BUNDLE,
     "trusted_root": ATTACKER.public_key_hex,
     "authorizer_pk": AUTHORIZER.public_key_hex},
    {"valid": False})

# ---- schema layer ---------------------------------------------------------
SCHEMA_DOCS = {
    "mandate.schema.json": ROOT_SPEC,
    "delegation-chain.schema.json": CHAIN,
    "revocation.schema.json": revoke_child,
    "receipt.schema.json": RECEIPTS[1],
    "receipt-checkpoint.schema.json": anchored_checkpoint,
    "anchor-log-entry.schema.json": anchor_entry,
    "capability-profile.schema.json": profile,
    "capability-registry.schema.json": registry_document(),
    "provider-presentation.schema.json": token_chain,
    "purchase-presentation.schema.json": purchase_big,
    "authorization.schema.json": _authorization,
    "evidence-bundle.schema.json": BUNDLE,
}
for i, (name, doc) in enumerate(sorted(SCHEMA_DOCS.items()), 1):
    add(f"schema-{i:02d}", "schema",
        f"Reference {name} document is schema-valid.",
        {"schema": name, "document": doc}, {"valid": True})

SCHEMA_NEGATIVES = [
    ("mandate.schema.json",
     mut(ROOT_SPEC, lambda s: s.pop("workspace")),
     "mandate without workspace"),
    ("mandate.schema.json",
     mut(ROOT_SPEC, lambda s: s["spend"].update({"total_minor": 0})),
     "spend total of zero"),
    ("delegation-chain.schema.json",
     mut(CHAIN, lambda c: c[0].update({"v": 2})),
     "chain link version 2"),
    ("revocation.schema.json",
     mut(revoke_child, lambda r: r.pop("signature")),
     "revocation without signature"),
    ("receipt.schema.json",
     mut(RECEIPTS[1], lambda r: r.update({"decision": "maybe"})),
     "receipt decision outside the enum"),
    ("receipt-checkpoint.schema.json",
     mut(checkpoint, lambda c: c.update(
         {"schema": "mandgrid-receipt-checkpoint/2"})),
     "checkpoint schema version 2"),
    ("anchor-log-entry.schema.json",
     mut(anchor_entry, lambda e: e.update({"seq": -1})),
     "negative anchor seq"),
    ("capability-profile.schema.json",
     mut(profile, lambda p: p.update({"kind": "plugin"})),
     "profile kind outside the enum"),
    ("capability-registry.schema.json",
     mut(registry_document(), lambda r: r.update({"count": -1})),
     "negative registry count"),
    ("provider-presentation.schema.json",
     mut(token_chain, lambda t: t.update({"mode": "bearer"})),
     "presentation mode outside the enum"),
    ("purchase-presentation.schema.json",
     mut(purchase, lambda t: t["intent"].update(
         {"amount_minor": 0})),
     "zero purchase amount"),
    ("authorization.schema.json",
     mut(_authorization, lambda a: a.update({"fee_bps": 500})),
     "fee_bps outside the 10-50 band"),
    ("evidence-bundle.schema.json",
     mut(BUNDLE, lambda b: b.pop("settlement")),
     "bundle without settlement"),
]
for i, (name, doc, why) in enumerate(SCHEMA_NEGATIVES, 1):
    add(f"schema-neg-{i:02d}", "schema",
        f"Schema rejects: {why}.",
        {"schema": name, "document": doc}, {"valid": False})

document = {
    "schema": "mandgrid-conformance/1",
    "spec_version": "1.0.0-draft",
    "description": "Mandgrid wire-format conformance vectors. "
                   "Generated by tools/generate_vectors.py with "
                   "fixed seeds/clock; see SPEC.md section 11 for "
                   "the vector format and conformance claim rules.",
    "count": len(vectors),
    "vectors": vectors,
}
out = Path(__file__).resolve().parents[1] / "conformance" / "vectors.json"
out.write_text(json.dumps(document, indent=1, sort_keys=False) + "\n")
print(f"wrote {out} with {len(vectors)} vectors")
