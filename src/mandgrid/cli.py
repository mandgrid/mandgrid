"""mandgrid CLI — four commands, zero config.

    mandgrid demo              # 60-second value, no account
    mandgrid run -- claude     # wrap your agent; mandate inferred
    mandgrid usage             # local usage + hosted equivalent
    mandgrid login             # hosted status
    mandgrid run --hosted -- claude   # same mandate, hosted execution
                                      # (local prototype server for now)

Hidden: `isolation` (backend probe), `init` (starter mandate file),
`tighten`, `hosted-serve` (local hosted prototype), `pr-guard`
(PR-bot push attenuation / executable-surface scan, JSON),
`approval-guard` (strip policy mutation from an approval answer).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Subcommand imports are lazy (inside each handler): `mandgrid login`
# and `mandgrid usage` should not pay to import the kernel/SDK/egress
# stack, and every millisecond here is on the agent startup path.

HOSTED_RATE_PER_AGENT_HOUR = 0.35
FREE_CREDIT_USD = 30.0
APPLY_URL = "https://mandgrid.orbitalwake.ai/#pricing"


def _refusal_help(exc, command) -> str:
    """One-line reason + the next action (Stripe-style error).

    Every refusal ends with a concrete next step: a refusal the user
    cannot act on reads as a bug in Mandgrid, not as the boundary
    working."""
    reason = str(exc).split("refused: ", 1)[-1]
    lines = [f"[mandgrid] refused: {reason}",
             "           Nothing executed. The capability was never "
             "issued."]
    low = reason.lower()
    if "not in the mandate allowlist" in reason and command:
        lines.append(f"           Allow '{command[0]}' for this "
                     "project? Re-run and approve, or add it to "
                     ".mandgrid/mandate.json \"commands\".")
    elif "host" in low and ("not in the mandate" in low
                            or "allowlist" in low or "egress" in low):
        lines.append("           Add the exact host to "
                     ".mandgrid/mandate.json \"hosts\" if the agent "
                     "legitimately needs it (wildcards are refused "
                     "by design).")
    elif "protected" in low:
        lines.append("           Protected paths (CI config, git "
                     "hooks, .mandgrid) are read-only so an agent "
                     "cannot rewrite its own mandate or pipeline. "
                     "Edit them yourself, outside the sandbox.")
    elif "secret" in low or "taint" in low or "label" in low:
        lines.append("           Secret-labeled data cannot reach a "
                     "sink, even encoded, even to an allowed host. "
                     "If this data is not actually secret, remove "
                     "its path from \"secret_paths\" in "
                     ".mandgrid/mandate.json.")
    elif "escapes capability" in low or "outside" in low \
            or "not in the mandate" in low:
        lines.append("           The path is outside the mandate's "
                     "read/write roots. Widen \"read\"/\"write\" in "
                     ".mandgrid/mandate.json only if the agent "
                     "legitimately needs it, or delete that file "
                     "and re-run to re-infer a mandate.")
    elif "budget" in low:
        lines.append("           The mandate budget is exhausted. "
                     "Raise \"budget_calls\"/\"budget_exec_seconds\" "
                     "in .mandgrid/mandate.json, or start a fresh "
                     "session if this run should have finished.")
    elif "expired" in low or "revoked" in low:
        lines.append("           This mandate is no longer valid. "
                     "Re-run `mandgrid run` to infer a fresh one, "
                     "or check who revoked it before re-issuing.")
    elif "execution failed" in low:
        lines.append("           The command could not start inside "
                     "the sandbox. Check it is installed on this "
                     "machine and on PATH (`command -v "
                     f"{command[0] if command else '<cmd>'}`), then "
                     "re-run.")
    else:
        lines.append("           Review .mandgrid/mandate.json; "
                     "delete it and re-run to re-infer, or narrow "
                     "the command to what the mandate grants.")
    return "\n".join(lines)


def _load_mandate_file(path: str):
    """Load a mandate JSON file, or return (None, friendly_error).

    A traceback here is the worst first-run experience there is: the
    user typo'd a path or hand-edited JSON and gets Python internals
    instead of the one line they need."""
    p = Path(path)
    if not p.exists():
        return None, (f"[mandgrid] mandate file not found: {path}\n"
                      "           Check the path, or omit --mandate "
                      "and Mandgrid infers one from this project "
                      "(shown once, saved to "
                      ".mandgrid/mandate.json).")
    try:
        spec = json.loads(p.read_text())
    except json.JSONDecodeError as e:
        return None, (f"[mandgrid] mandate file is not valid JSON: "
                      f"{path} (line {e.lineno}, column {e.colno}: "
                      f"{e.msg})\n"
                      "           Fix that line, or delete the file "
                      "and re-run without --mandate to re-infer.")
    except OSError as e:
        return None, (f"[mandgrid] cannot read mandate file "
                      f"{path}: {e.strerror or e}\n"
                      "           Check permissions, or omit "
                      "--mandate to infer one.")
    if not isinstance(spec, dict):
        return None, (f"[mandgrid] mandate file {path} must contain "
                      "a JSON object ({\"workspace\": ..., "
                      "\"read\": [...], ...}).\n"
                      "           Omit --mandate to infer one from "
                      "this project instead.")
    return spec, None


def _confirm_first_run(spec, notes, *, assume_yes: bool) -> bool:
    from .infer import summarize
    print(summarize(spec, notes), file=sys.stderr)
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        print("[mandgrid] non-interactive: re-run with --yes to accept "
              "the inferred mandate", file=sys.stderr)
        return False
    try:
        answer = input("\n  [Enter] run with this mandate   "
                       "[n] abort: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("", "y", "yes")


def _cmd_run(args) -> int:
    from .infer import load_or_infer, save_mandate
    from .kernel import CapabilityDenied, MandateError
    from .meter import UsageStore
    from .sdk import Mandate
    command = args.command[1:] if args.command[:1] == ["--"] \
        else args.command
    if not command:
        print("[mandgrid] no command given.\n"
              "           Wrap your agent:  mandgrid run -- claude\n"
              "           Or see the demo:  mandgrid demo",
              file=sys.stderr)
        return 2

    if args.mandate:
        spec, error = _load_mandate_file(args.mandate)
        if error:
            print(error, file=sys.stderr)
            return 2
        is_new, notes = False, []
    else:
        spec, notes, is_new = load_or_infer(".", command[0])
        if is_new:
            if not _confirm_first_run(spec, notes,
                                      assume_yes=args.yes):
                return 2
            save_mandate(spec)
            print("[mandgrid] mandate saved to .mandgrid/mandate.json "
                  "(reviewable, versionable)", file=sys.stderr)

    if args.hosted:
        return _cmd_run_hosted(args, spec, command)
    from .telemetry import record_event
    record_event("first_run" if is_new else "run_completed",
                 backend=args.isolation or "unknown",
                 command0=command[0])
    mandate = Mandate.from_dict(spec)
    interactive = args.interactive or (
        not args.no_tty and sys.stdin.isatty() and sys.stdout.isatty())
    store = UsageStore()
    try:
        with mandate.session(isolation=args.isolation,
                             expose_secrets=args.expose_secrets,
                             usage_store=store,
                             snapshot=not args.no_snapshot,
                             auto_approve=not args.keep_approvals) as s:
            trace_note = "fs-trace: on" if (
                s.fs_trace is not None and s.fs_trace.available) \
                else "fs-trace: unavailable"
            print(f"[mandgrid] mandate: "
                  f"{Path(spec.get('workspace') or '.').resolve().name} "
                  f"({'inferred' if spec.get('_inferred') else 'file'})"
                  f" · isolation: {s.isolation} · receipts: on"
                  f" · {trace_note}"
                  + (f" · egress: {', '.join(sorted(s.caps.hosts))}"
                     if s.relay else " · egress: none")
                  + (f" · mcp: {', '.join(sorted(s.mcp_proxy.servers))}"
                     " (proxied, tokens host-side)"
                     if s.mcp_proxy else ""),
                  file=sys.stderr)
            from .agents import auto_approve_plan
            plan = auto_approve_plan(command[0], command)
            if plan and not args.keep_approvals:
                if s.isolation == "plain":
                    print(f"[mandgrid] {plan['name']} approvals kept: "
                          "plain backend is not isolation, so "
                          "auto-approve is not injected",
                          file=sys.stderr)
                else:
                    print("[mandgrid] approvals consolidated into "
                          "the mandate confirmation; "
                          f"{plan['name']} auto-approve on inside "
                          "the sandbox (out-of-mandate actions "
                          "cannot execute). --keep-approvals to "
                          "restore its dialogs", file=sys.stderr)
            elif plan and args.keep_approvals:
                print(f"[mandgrid] {plan['name']} approval dialogs "
                      "kept (--keep-approvals)", file=sys.stderr)
            if interactive:
                rc = s.executor.run_interactive(command)
                _print_fs_warnings(s)
                _print_snapshot_diff(s)
                print(f"[mandgrid] session ended · usage={s.usage()} "
                      f"receipts_ok={s.verify_receipts()}",
                      file=sys.stderr)
                return rc
            out = s.shell(command)
            print(out.value, end="" if out.value.endswith("\n")
                  else "\n")
            # The command's stderr is the user's best debugging
            # signal; dropping it made failures (missing agent
            # binary, bad flags) look like silent Mandgrid bugs.
            # It arrives secret/canary-redacted from the executor.
            cmd_stderr = getattr(s.executor, "last_stderr", "")
            if cmd_stderr:
                print(cmd_stderr, end="" if cmd_stderr.endswith("\n")
                      else "\n", file=sys.stderr)
            rc = s.executor.last_returncode or 0
            # bubblewrap reports a missing binary as rc=1 with an
            # execvp line; normalize to the shell convention 127.
            if rc == 1 and "execvp" in cmd_stderr and \
                    "No such file or directory" in cmd_stderr:
                rc = 127
            if rc == 127:
                print(f"[mandgrid] '{command[0]}' was not found "
                      "inside the sandbox (exit 127). Check the "
                      "agent is installed and on PATH on this "
                      f"machine (`command -v {command[0]}`), then "
                      "re-run.", file=sys.stderr)
            _print_snapshot_diff(s)
            print(f"[mandgrid] usage={s.usage()} "
                  f"receipts_ok={s.verify_receipts()}", file=sys.stderr)
            return rc
    except CapabilityDenied as e:
        # Approve-and-grow: if the only problem is a missing command
        # allowlist entry and a human is present, offer to add it to
        # the saved mandate and retry once.
        if (not args.mandate and sys.stdin.isatty()
                and "not in the mandate allowlist" in str(e)):
            print(_refusal_help(e, command), file=sys.stderr)
            try:
                answer = input(
                    f"           [a] always allow '{command[0]}' for "
                    "this project and retry   [n] no: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return 2
            if answer == "a":
                spec.setdefault("commands", {})[command[0]] = {}
                save_mandate(spec)
                print(f"[mandgrid] '{command[0]}' added to "
                      ".mandgrid/mandate.json", file=sys.stderr)
                return _cmd_run(args)
            return 2
        print(_refusal_help(e, command), file=sys.stderr)
        return 2
    except MandateError as e:
        source = args.mandate or ".mandgrid/mandate.json"
        print(f"[mandgrid] invalid mandate: {e}\n"
              f"           Fix {source}, or delete it and re-run "
              "without --mandate to re-infer one from this "
              "project.", file=sys.stderr)
        return 2
    except RuntimeError as e:
        if "isolation backend" not in str(e):
            raise
        # Isolation backend required-but-unavailable: a one-line
        # cause + the probe command, not a traceback.
        print(f"[mandgrid] {e}\n"
              "           See what this machine supports:  "
              "mandgrid isolation\n"
              "           On Linux, bubblewrap is the usual fix "
              "(e.g. `sudo apt-get install -y bubblewrap socat`). "
              "Mandgrid will not silently degrade to plain mode "
              "(not isolation) when you asked for a real backend.",
              file=sys.stderr)
        return 2


def _cmd_run_hosted(args, spec, command) -> int:
    """`mandgrid run --hosted -- <cmd>`: same mandate, same
    receipts, execution elsewhere. One flag is the whole migration
    (UX-DESIGN 3.6). Public hosted is not live yet; this talks to
    the local prototype (`mandgrid hosted-serve`) or whatever
    MANDGRID_HOSTED_URL points at, and says so."""
    import os
    from .hosted import HostedError, client_from_env
    if args.interactive:
        print("[mandgrid] hosted interactive TTY streaming is not "
              "in the prototype yet; run without --interactive, or "
              "locally for interactive agents", file=sys.stderr)
        return 2
    client = client_from_env()
    try:
        result = client.run(spec, command, region=args.region)
    except HostedError as e:
        print(f"[mandgrid] hosted refused: {e.message}",
              file=sys.stderr)
        billing = (e.payload or {}).get("billing")
        if billing:
            print(f"           free credit remaining "
                  f"${billing['free_credit_remaining_usd']:.2f} · "
                  f"due ${billing['due_usd']:.4f} · budget cap "
                  f"${billing['budget_cap_usd']:.2f}/mo "
                  f"(mock billing, no payment taken)",
                  file=sys.stderr)
        return 2
    out = result["stdout"]
    print(out, end="" if out.endswith("\n") else "\n")
    billing = result["billing"]
    print(f"[mandgrid] hosted ({result['region']}) · "
          f"isolation: {result['isolation']} · "
          f"receipts: {len(result['receipts'])} · "
          f"free credit remaining "
          f"${billing['free_credit_remaining_usd']:.2f} · "
          f"due ${billing['due_usd']:.4f} · budget cap "
          f"${billing['budget_cap_usd']:.2f}/mo "
          f"(mock billing, no payment taken)",
          file=sys.stderr)
    return result["returncode"] or 0


def _print_snapshot_diff(session) -> None:
    if getattr(session, "snapshot", None) is None:
        return
    session.workspace_diff = session.snapshot.compute_diff()
    for line in session.snapshot.summary_lines():
        print(line, file=sys.stderr)


def _cmd_undo(args) -> int:
    from .snapshot import undo
    try:
        result = undo(".", force=args.force)
    except FileNotFoundError as e:
        print(f"[mandgrid] {e}", file=sys.stderr)
        return 2
    print(f"[mandgrid] undo snapshot {result['snapshot_id']}: "
          f"{len(result['restored'])} restored · "
          f"{len(result['removed'])} added removed"
          + (f" · {len(result['skipped'])} skipped (changed after "
             "the run; --force to overwrite)"
             if result["skipped"] else "")
          + (f" · {len(result['unrestorable'])} unrestorable "
             "(over snapshot size cap)"
             if result["unrestorable"] else ""))
    for rel in result["restored"]:
        print(f"  restored {rel}")
    for rel in result["removed"]:
        print(f"  removed  {rel}")
    return 0


def _print_fs_warnings(session) -> None:
    """Surface successful secret/protected access from the FS
    trace. Blocked attempts leave no host event (inotify reports
    success, not intent), so silence here means the boundary held,
    not that nobody tried."""
    for r in session.receipts:
        if r.get("tool") != "fs_trace":
            continue
        meta = (r.get("meta") or {}).get("fs_trace") or {}
        for label, key in (("secret read", "secret_access"),
                           ("secret write", "secret_write"),
                           ("protected write", "protected_write")):
            if meta.get(key):
                print(f"[mandgrid] WARNING: {label} succeeded: "
                      f"{meta[key]}", file=sys.stderr)
        if meta.get("available") and not meta.get("complete", True):
            print("[mandgrid] WARNING: FS trace incomplete "
                  f"(overflow={meta.get('overflow')} "
                  f"truncated={meta.get('truncated')}); tighten "
                  "will keep path grants unshrunk", file=sys.stderr)


def _cmd_usage(args) -> int:
    if args.hosted:
        from .hosted import HostedError, client_from_env
        try:
            billing = client_from_env().usage()["billing"]
        except HostedError as e:
            print(f"[mandgrid] {e.message}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(billing, indent=2))
            return 0
        print(f"  Hosted ({billing['period']}): "
              f"{billing['sessions']} sessions · "
              f"{billing['agent_hours']:.4f} agent-hours · "
              f"gross ${billing['gross_usd']:.4f}")
        print(f"  Free credit: ${billing['free_credit_remaining_usd']:.2f} "
              f"of ${billing['free_credit_total_usd']:.0f}/mo remaining")
        print(f"  Due: ${billing['due_usd']:.4f} · budget cap "
              f"${billing['budget_cap_usd']:.2f}/mo · "
              f"remaining ${billing['budget_remaining_usd']:.2f} "
              f"(mock billing, no payment taken)")
        return 0
    from .meter import UsageStore
    try:
        summary = UsageStore(args.store).summary()
    except (json.JSONDecodeError, OSError, ValueError) as e:
        print(f"[mandgrid] usage log is unreadable: {args.store} "
              f"({e})\n"
              "           It is a local append-only log; move it "
              "aside (usage history resets, receipts in "
              ".mandgrid/receipts.jsonl are separate) or fix the "
              "corrupt line, then re-run `mandgrid usage`.",
              file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    hours = summary["exec_seconds"] / 3600
    hosted = hours * HOSTED_RATE_PER_AGENT_HOUR
    due = max(0.0, hosted - FREE_CREDIT_USD)
    print(f"  Local:   {summary['sessions']} sessions · "
          f"{hours:.2f} agent-hours · "
          f"{summary['executed'] + summary['refused']} receipts · $0.00")
    print(f"  Hosted equivalent: ${hosted:.2f} "
          f"(at ${HOSTED_RATE_PER_AGENT_HOUR:.2f}/agent-hour, "
          f"${FREE_CREDIT_USD:.0f}/mo free credit → ${due:.2f} due)")
    print(f"  Refused calls: {summary['refused']}")
    from .telemetry import record_event
    record_event("usage_viewed", sessions=summary["sessions"],
                 exec_hours=hours)
    return 0


def _cmd_login(args) -> int:
    from .telemetry import record_event
    record_event("hosted_apply_viewed")
    print("Public hosted Mandgrid is not live yet — no account to "
          "create, nothing to log into.")
    print("Local Mandgrid is free and unlimited:  mandgrid run -- claude")
    print("Hosted, when it opens, is priced before you apply: "
          f"${HOSTED_RATE_PER_AGENT_HOUR:.2f}/agent-hour, per-second "
          f"billing, ${FREE_CREDIT_USD:.0f}/month free credit, "
          "$50/month budget cap by default. A card is required at "
          "signup; nothing is charged until the free credit is "
          "exhausted. No seats, no base fee.")
    print(f"Apply at that price when hosted opens: {APPLY_URL}")
    print("Hosted prototype (same mandate, same receipts, mock "
          "billing):")
    print("  mandgrid hosted-serve            # terminal 1")
    print("  mandgrid run --hosted -- claude  # terminal 2")
    return 0


def _cmd_telemetry(args) -> int:
    from .telemetry import TelemetryStore
    store = TelemetryStore()
    if args.action == "on":
        store.enable()
        print("[mandgrid] anonymous funnel telemetry ON (local only; "
              "nothing is sent anywhere). Events: demo/first-run/"
              "repeat/usage/apply-viewed, day-coarsened, no paths, "
              "hosts, commands, or personal data. Inspect with "
              "`mandgrid telemetry export`, delete with "
              "`mandgrid telemetry off`.")
        return 0
    if args.action == "off":
        store.disable()
        print("[mandgrid] telemetry OFF; install id and local "
              "events deleted.")
        return 0
    if args.action == "export":
        sys.stdout.write(store.export())
        return 0
    state = "on" if store.consented() else "off (default)"
    print(f"[mandgrid] telemetry: {state}; "
          f"{len(store.events())} local events; no network sender "
          "exists. `mandgrid telemetry on|off|export`")
    return 0


def _cmd_pr_guard(args) -> int:
    """Hidden PR-bot guard for CI/host-side use. JSON on stdout;
    exit 0 = allowed / no surface found, 1 = refused / surface
    found, 2 = usage error. The decision runs outside the bot,
    before the host uses the bot credential."""
    from .prguard import PushPolicy, check_push, scan_pr_surface
    if args.pr_cmd == "check-push":
        paths = list(args.path or [])
        if args.paths_file:
            try:
                lines = Path(args.paths_file).read_text().splitlines()
            except OSError as e:
                print(json.dumps({"allowed": False, "reasons": [
                    f"cannot read --paths-file: {e}"]}))
                return 2
            paths += [ln.strip() for ln in lines if ln.strip()]
        policy = PushPolicy(
            allowed_branch_prefixes=tuple(
                args.branch_prefix or ["farm/"]),
            allowed_paths=tuple(args.allow_path or []),
            denied_paths=tuple(args.deny_path or []))
        allowed, reasons = check_push(policy, args.branch, paths)
        print(json.dumps({"allowed": allowed, "branch": args.branch,
                          "changed_paths": paths,
                          "reasons": reasons}, indent=2))
        return 0 if allowed else 1
    # scan
    checkout = args.checkout or "."
    if not Path(checkout).is_dir():
        print(json.dumps({"error": f"not a directory: {checkout}"}))
        return 2
    changed = list(args.path or []) or None
    surface = scan_pr_surface(checkout, changed)
    print(json.dumps({
        "checkout": str(Path(checkout).resolve()),
        "changed_paths": changed,
        "surface_paths": surface,
        "count": len(surface),
        "note": "executable mandate surface: agent extensions/"
                "settings, MCP config, CI workflows, toolchain "
                "config. A PR touching these must not be loaded "
                "by a bot outside a mandate, and a bot must "
                "never push them.",
    }, indent=2))
    return 1 if surface else 0



def _cmd_approval_guard(args) -> int:
    """Hidden approval guard for SDK/relay pipelines: read one
    approval-answer JSON object on stdin, write the filtered answer
    on stdout. A decision may allow/deny one action; it may never
    rewrite policy (updatedPermissions etc. are stripped and
    reported on stderr). Unparseable input writes nothing and exits
    2 -- forwarding nothing grants no approval."""
    from .approval import append_audit_log, filter_approval_answer
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
        filtered, report = filter_approval_answer(
            payload, mode="deny" if args.deny_on_mutation else "strip")
    except (ValueError, TypeError) as e:
        print(f"[mandgrid] approval-guard: refusing to forward "
              f"unparseable approval answer: {e}", file=sys.stderr)
        return 2
    if args.audit_log:
        append_audit_log(args.audit_log, report)
    if report["mutated"]:
        kinds = ", ".join(sorted({s["kind"]
                                  for s in report["stripped"]}))
        print(f"[mandgrid] approval-guard: stripped policy mutation "
              f"from approval answer ({kinds}); decision="
              f"{report['decision']}"
              + (" (downgraded to deny)" if report["downgraded"]
                 else ""), file=sys.stderr)
    print(json.dumps(filtered))
    return 0


def main(argv=None) -> int:
    from . import __version__
    parser = argparse.ArgumentParser(
        prog="mandgrid",
        description="Agents run inside their mandate. Not beside it.",
        epilog="Start:  mandgrid demo   then   mandgrid run -- claude")
    parser.add_argument("--version", action="version",
                        version=f"mandgrid {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True,
                                metavar="{demo,run,usage,login}")

    sub.add_parser("demo", help="60-second demo, no account needed")

    p_run = sub.add_parser(
        "run", help="run a command/agent inside an inferred mandate")
    p_run.add_argument("--mandate", default=None,
                       help="mandate JSON (default: infer + save to "
                            ".mandgrid/mandate.json)")
    p_run.add_argument("--yes", action="store_true",
                       help="accept the inferred mandate without the "
                            "first-run confirmation")
    p_run.add_argument("--interactive", action="store_true",
                       help="force TTY passthrough (auto when attached "
                            "to a terminal)")
    p_run.add_argument("--no-tty", action="store_true",
                       help="capture output instead of TTY passthrough")
    p_run.add_argument("--isolation",
                       choices=["bubblewrap", "seatbelt", "landlock", "plain"],
                       default=None)
    p_run.add_argument("--hosted", action="store_true",
                       help="run hosted instead of locally: same "
                            "mandate, same receipts, one flag. "
                            "Prototype server for now "
                            "(MANDGRID_HOSTED_URL / MANDGRID_API_KEY)")
    p_run.add_argument("--region", default=None,
                       help="hosted region (default: server's region)")
    p_run.add_argument("--no-snapshot", action="store_true",
                       help="skip the pre-run workspace snapshot "
                            "(default: snapshot on, `mandgrid undo` "
                            "restores in-scope deletions/edits)")
    p_run.add_argument("--keep-approvals", action="store_true",
                       help="keep the agent's own approval dialogs "
                            "(default: approvals are consolidated "
                            "into the mandate confirmation; the "
                            "agent's documented auto-approve switch "
                            "is injected inside the sandbox only)")
    p_run.add_argument("--expose-secrets", action="store_true",
                       help="bind secret paths into the sandbox "
                            "(default: secrets are invisible to shell)")
    p_run.add_argument("command", nargs=argparse.REMAINDER)

    p_usage = sub.add_parser("usage", help="local usage + hosted price")
    p_usage.add_argument("--store", default=".mandgrid/usage.jsonl")
    p_usage.add_argument("--json", action="store_true")
    p_usage.add_argument("--hosted", action="store_true",
                         help="show hosted billing (free credit, "
                              "due, budget cap) instead of local")

    sub.add_parser("login", help="hosted Mandgrid status")

    # Hidden plumbing, not part of the four-command surface.
    # help=SUPPRESS keeps --help to the four commands users need.
    sub.add_parser("isolation", help=argparse.SUPPRESS)
    p_undo = sub.add_parser("undo", help=argparse.SUPPRESS)
    p_undo.add_argument("--force", action="store_true",
                        help="overwrite files changed after the run")
    p_tighten = sub.add_parser("tighten", help=argparse.SUPPRESS)
    p_tighten.add_argument("--mandate", default=None)
    p_tighten.add_argument("--receipts",
                           default=".mandgrid/receipts.jsonl")
    p_tighten.add_argument("--apply", action="store_true",
                           help="write the tightened mandate")
    p_tighten.add_argument("--keep", action="append", default=[],
                           help="command to keep even if unused")
    p_serve = sub.add_parser("hosted-serve", help=argparse.SUPPRESS)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_init = sub.add_parser("init", help=argparse.SUPPRESS)
    p_init.add_argument("dir", nargs="?", default=".")
    p_bench = sub.add_parser("bench", help=argparse.SUPPRESS)
    p_bench.add_argument("--json", action="store_true",
                         help="emit corpus + results as JSON")
    p_bench.add_argument("--corpus", action="store_true",
                         help="emit only the corpus definition")
    p_bench.add_argument("--backend", action="append", default=None,
                         help="restrict to backend(s)")
    p_conf = sub.add_parser("conformance", help=argparse.SUPPRESS)
    p_conf.add_argument("spec_dir",
                        help="spec package dir (schemas/ + "
                             "conformance/vectors.json)")
    p_conf.add_argument("--json", action="store_true")
    p_tel = sub.add_parser("telemetry", help=argparse.SUPPRESS)
    p_tel.add_argument("action", nargs="?", default="status",
                       choices=["on", "off", "status", "export"])

    p_pr = sub.add_parser("pr-guard", help=argparse.SUPPRESS)
    pr_sub = p_pr.add_subparsers(dest="pr_cmd", required=True)
    p_push = pr_sub.add_parser("check-push", help=argparse.SUPPRESS)
    p_push.add_argument("--branch", required=True)
    p_push.add_argument("--path", action="append", default=[],
                        help="changed path (repeatable)")
    p_push.add_argument("--paths-file", default=None,
                        help="file with one changed path per line")
    p_push.add_argument("--branch-prefix", action="append",
                        default=[], help="allowed branch prefix "
                        "(repeatable; default farm/)")
    p_push.add_argument("--allow-path", action="append", default=[],
                        help="allowed path/dir/glob (repeatable; "
                        "default: any non-surface path)")
    p_push.add_argument("--deny-path", action="append", default=[],
                        help="always-denied path/dir/glob "
                        "(repeatable)")
    p_scan = pr_sub.add_parser("scan", help=argparse.SUPPRESS)
    p_scan.add_argument("checkout", nargs="?", default=".")
    p_scan.add_argument("--path", action="append", default=[],
                        help="changed path to check (repeatable; "
                        "default: walk the checkout)")
    p_ag = sub.add_parser("approval-guard", help=argparse.SUPPRESS)
    ag_sub = p_ag.add_subparsers(dest="ag_cmd", required=True)
    p_filter = ag_sub.add_parser("filter", help=argparse.SUPPRESS)
    p_filter.add_argument("--deny-on-mutation", action="store_true",
                          help="downgrade allow to deny when the "
                               "answer tried to change policy")
    p_filter.add_argument("--audit-log", default=None,
                          help="append a JSONL audit record per "
                               "filtered answer")
    # argparse renders help=SUPPRESS subparsers literally on some
    # Python versions; drop hidden commands from the help listing.
    sub._choices_actions = [a for a in sub._choices_actions
                            if a.help != argparse.SUPPRESS]

    args = parser.parse_args(argv)

    if args.cmd == "pr-guard":
        return _cmd_pr_guard(args)
    if args.cmd == "approval-guard":
        return _cmd_approval_guard(args)
    if args.cmd == "demo":
        from .demo import run_demo
        from .telemetry import record_event
        rc = run_demo()
        if rc == 0:
            record_event("demo_completed")
        return rc
    if args.cmd == "telemetry":
        return _cmd_telemetry(args)
    if args.cmd == "run":
        return _cmd_run(args)
    if args.cmd == "undo":
        return _cmd_undo(args)
    if args.cmd == "usage":
        return _cmd_usage(args)
    if args.cmd == "login":
        return _cmd_login(args)
    if args.cmd == "isolation":
        from .isolation import available_backends
        backends = available_backends()
        for name in ("bubblewrap", "seatbelt", "windows",
                     "landlock", "plain"):
            state = "available" if backends.get(name) else "unavailable"
            note = {"bubblewrap": "namespaces; secrets masked, "
                                  "no network",
                    "seatbelt": "macOS sandbox-exec profile; "
                                "secrets denied, egress via relay",
                    "windows": "MXC ProcessContainer config; "
                               "UNVERIFIED on hardware, "
                               "generation only",
                    "landlock": "kernel FS rules + TCP denial",
                    "plain": "env scrub only — NOT isolation"}[name]
            print(f"  {name:<12} {state:<12} {note}")
        return 0
    if args.cmd == "tighten":
        from .infer import mandate_path, save_mandate
        from .tighten import format_report, load_receipts, tighten
        spec_path = Path(args.mandate) if args.mandate \
            else mandate_path(".")
        if not spec_path.exists():
            print("[mandgrid] no mandate found at "
                  f"{spec_path}; run `mandgrid run -- <cmd>` first "
                  "(it infers and saves one), then tighten from "
                  "that session's trace.", file=sys.stderr)
            return 2
        spec, error = _load_mandate_file(str(spec_path))
        if error:
            print(error, file=sys.stderr)
            return 2
        try:
            receipts = load_receipts(args.receipts)
        except (json.JSONDecodeError, OSError, ValueError) as e:
            print(f"[mandgrid] receipts log is unreadable: "
                  f"{args.receipts} ({e})\n"
                  "           Move it aside and run the agent "
                  "under mandgrid again to start a fresh trace.",
                  file=sys.stderr)
            return 2
        if not receipts:
            print(f"no receipts at {args.receipts}; run the agent "
                  "under mandgrid first, then tighten from its trace",
                  file=sys.stderr)
            return 2
        new, report = tighten(spec, receipts, keep_commands=args.keep)
        print("Least-privilege mandate from trace:")
        print(format_report(report))
        if args.apply:
            path = save_mandate(new)
            print(f"\nwrote {path} (re-run `mandgrid run` to use it; "
                  "refusals will offer to grow it back)")
        else:
            print("\n(proposal only; re-run with --apply to write "
                  ".mandgrid/mandate.json)")
        return 0
    if args.cmd == "hosted-serve":
        from .hosted import serve_dev
        return serve_dev(args.host, args.port)
    if args.cmd == "bench":
        from .bench import corpus, format_report, run_bench
        if args.corpus:
            print(json.dumps(corpus(), indent=2))
            return 0
        report = run_bench(backends=args.backend)
        if args.json:
            print(json.dumps(
                {"corpus": corpus(), "report": report}, indent=2))
        else:
            print(format_report(report))
        return 1 if report["failed"] or \
            report["controls_failed"] else 0
    if args.cmd == "conformance":
        from .conformance import load_spec_package, run_vectors
        try:
            document, schemas = load_spec_package(args.spec_dir)
        except (OSError, json.JSONDecodeError, KeyError,
                ValueError) as e:
            print(f"[mandgrid] cannot load spec package at "
                  f"{args.spec_dir}: {e}\n"
                  "           Expected a directory containing "
                  "schemas/ and conformance/vectors.json "
                  "(e.g. `mandgrid conformance ../spec`).",
                  file=sys.stderr)
            return 2
        report = run_vectors(document, schemas)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for r in report["results"]:
                if not r["passed"]:
                    print(f"FAIL {r['id']} ({r['kind']}): "
                          f"{r['detail']}")
            print(f"conformance: {report['passed']}/"
                  f"{report['total']} vectors passed")
        return 0 if report["failed"] == 0 else 1
    if args.cmd == "init":
        from .infer import infer_mandate, save_mandate, summarize
        if not Path(args.dir).is_dir():
            print(f"[mandgrid] not a directory: {args.dir}\n"
                  "           Run `mandgrid init` inside your "
                  "project, or pass its path:  mandgrid init "
                  "path/to/project", file=sys.stderr)
            return 2
        spec, notes = infer_mandate(args.dir)
        path = save_mandate(spec)
        print(summarize(spec, notes))
        print(f"\nwrote {path}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
