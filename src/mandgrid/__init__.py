"""Mandgrid — mandate-enforced execution substrate for agents.

Agents don't get ambient authority. A mandate compiles to capabilities;
tool execution happens inside OS isolation (bubblewrap namespaces,
macOS seatbelt, or Landlock) with only those capabilities bound in, secret-derived data
carries information-flow labels that cannot reach a sink, and every
call leaves a signed, metered receipt.

Exports are lazy (PEP 562): `import mandgrid` alone must not pull in
the kernel/SDK/egress stack (~76ms cumulative import time on the dev
VM), because the CLI and the in-sandbox forwarder sit on the startup
path of every agent invocation. `from mandgrid import Mandate` and
`mandgrid.Mandate` work exactly as before.
"""

__version__ = "0.2.1"
__all__ = ["Mandate", "Session", "Result", "run", "Executor",
           "compile_mandate", "LabeledValue", "CapabilityDenied",
           "TaintViolation", "MandateError", "UsageStore",
           "TelemetryStore", "evaluate_funnel",
           "available_backends", "infer_mandate", "tighten",
           "Identity", "DelegatedMandate", "DelegationError", "FsTrace", "CanaryMonitor",
           "RevocationRegistry", "issue_root", "verify_chain",
           "McpProxy", "parse_mcp_config", "stdio_sub_mandate",
           "compile_vm_config", "sign_vm_config", "verify_vm_config",
           "vm_launch_plan", "VmRunner", "VmUnavailableError",
           "get_backend", "all_backends",
           "CAPABILITY_PROFILES", "validate_profile", "match_profile",
           "sign_profile", "verify_profile_signature",
           "diff_observed", "probe_mcp_stdio", "promote_profile",
           "verified_tool_allowlist",
           "HostedClient", "HostedServer", "HostedError",
           "BillingAccount",
           "ProviderVerifier", "ProviderError", "VerificationDecision",
           "FakeProviderServer", "make_presentation",
           "encode_presentation", "decode_presentation",
           "AnchorError", "AnchorLog", "CheckpointPolicy",
           "ReceiptCheckpointer", "make_checkpoint",
           "countersign_checkpoint", "verify_checkpoint",
           "verify_anchored_receipts", "verify_inclusion_proof",
           "ReputationBook", "ReputationError",
           "from_skillwall_scan", "extract_from_skill_dir",
           "convert_findings", "check_observed",
           "CommerceAuthorizer", "CommerceError",
           "FakeMerchantServer", "make_purchase_presentation",
           "make_approval", "verify_authorization",
           "verify_evidence_bundle", "fee_minor",
           "validate_schema", "run_conformance_vectors",
           "compile_pr_bot_mandate", "PushPolicy", "check_push",
           "scan_pr_surface", "filter_approval_answer",
           "classify_permission_update",
           "__version__"]

_LAZY = {
    "compile_pr_bot_mandate": ".prguard",
    "PushPolicy": ".prguard",
    "check_push": ".prguard",
    "scan_pr_surface": ".prguard",
    "filter_approval_answer": ".approval",
    "classify_permission_update": ".approval",
    "validate_schema": ".conformance",
    "run_conformance_vectors": ".conformance",
    "available_backends": ".isolation",
    "CanaryMonitor": ".canary",
    "CapabilityDenied": ".kernel",
    "Executor": ".kernel",
    "LabeledValue": ".kernel",
    "MandateError": ".kernel",
    "TaintViolation": ".kernel",
    "compile_mandate": ".kernel",
    "UsageStore": ".meter",
    "TelemetryStore": ".telemetry",
    "evaluate_funnel": ".telemetry",
    "infer_mandate": ".infer",
    "tighten": ".tighten",
    "Mandate": ".sdk",
    "Result": ".sdk",
    "Session": ".sdk",
    "run": ".sdk",
    "Identity": ".delegation",
    "DelegatedMandate": ".delegation",
    "DelegationError": ".delegation",
    "RevocationRegistry": ".delegation",
    "issue_root": ".delegation",
    "verify_chain": ".delegation",
    "FsTrace": ".fstrace",
    "McpProxy": ".mcp",
    "parse_mcp_config": ".mcp",
    "stdio_sub_mandate": ".mcp",
    "compile_vm_config": ".vm",
    "sign_vm_config": ".vm",
    "verify_vm_config": ".vm",
    "vm_launch_plan": ".vm",
    "VmRunner": ".vm",
    "VmUnavailableError": ".vm",
    "get_backend": ".vm",
    "all_backends": ".vm",
    "CAPABILITY_PROFILES": ".profiles",
    "validate_profile": ".profiles",
    "match_profile": ".profiles",
    "sign_profile": ".profiles",
    "verify_profile_signature": ".profiles",
    "diff_observed": ".profiles",
    "probe_mcp_stdio": ".profiles",
    "promote_profile": ".profiles",
    "verified_tool_allowlist": ".profiles",
    "HostedClient": ".hosted",
    "HostedServer": ".hosted",
    "HostedError": ".hosted",
    "BillingAccount": ".hosted",
    "ProviderVerifier": ".provider",
    "ProviderError": ".provider",
    "VerificationDecision": ".provider",
    "FakeProviderServer": ".provider",
    "make_presentation": ".provider",
    "encode_presentation": ".provider",
    "decode_presentation": ".provider",
    "AnchorError": ".anchor",
    "AnchorLog": ".anchor",
    "CheckpointPolicy": ".anchor",
    "ReceiptCheckpointer": ".anchor",
    "make_checkpoint": ".anchor",
    "countersign_checkpoint": ".anchor",
    "verify_checkpoint": ".anchor",
    "verify_anchored_receipts": ".anchor",
    "verify_inclusion_proof": ".anchor",
    "ReputationBook": ".reputation",
    "ReputationError": ".reputation",
    "from_skillwall_scan": ".skill_extract",
    "extract_from_skill_dir": ".skill_extract",
    "convert_findings": ".skill_extract",
    "check_observed": ".skill_extract",
    "CommerceAuthorizer": ".commerce",
    "CommerceError": ".commerce",
    "FakeMerchantServer": ".commerce",
    "make_purchase_presentation": ".commerce",
    "make_approval": ".commerce",
    "verify_authorization": ".commerce",
    "verify_evidence_bundle": ".commerce",
    "fee_minor": ".commerce",
}


def __getattr__(name):
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(
            f"module {__name__!r} has no attribute {name!r}")
    import importlib
    value = getattr(importlib.import_module(module_name, __name__),
                    name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(__all__)
