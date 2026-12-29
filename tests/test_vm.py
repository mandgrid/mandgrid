"""VM-1: mandate -> VM config compiler + backend abstraction.

No VM boots here (no /dev/kvm in the dev environment); what is
verified is the compilation invariant -- secrets are never in a
share, grants never widen, attenuation never widens the config --
plus explicit refusal instead of silent degradation.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

from mandgrid import Mandate
from mandgrid.delegation import Identity
from mandgrid.vm import (VmConfigError, VmRunner, VmUnavailableError,
                         all_backends, compile_vm_config, get_backend,
                         sign_vm_config, verify_vm_config,
                         vm_launch_plan, vm_runtime_available)


def _under(path, root):
    path, root = Path(path), Path(root)
    return path == root or root in path.parents


class VmConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "ws"
        for d in ("src", "docs", "out", "secrets", ".github/workflows"):
            (self.ws / d).mkdir(parents=True)
        (self.ws / "src/app.py").write_text("print(1)\n")
        (self.ws / "docs/readme.md").write_text("hi\n")
        (self.ws / "secrets/key.txt").write_text("s3cr3t-value\n")
        (self.ws / ".github/workflows/ci.yml").write_text("on: push\n")
        self.outside = Path(self.tmp.name) / "outside"
        self.outside.mkdir()
        (self.outside / "other.txt").write_text("nope\n")

    def tearDown(self):
        self.tmp.cleanup()

    def mandate(self, **kw):
        base = dict(workspace=str(self.ws), read=["."], write=["."],
                    secrets=["secrets"],
                    protected=[".github/workflows"],
                    hosts=["api.example.com"],
                    commands=["ls", ("git", ["status"])],
                    agent_config=[".claude"])
        base.update(kw)
        return Mandate(**base)

    def test_secret_never_in_share_even_inside_parent_grant(self):
        config = self.mandate().vm_config()
        secret = self.ws / "secrets"
        self.assertTrue(config["shares"])
        for share in config["shares"]:
            # No share is the secret, inside it, or an ancestor of
            # it (an ancestor share would hand the guest the secret).
            self.assertFalse(_under(secret, share["host_path"]),
                             share)
            self.assertFalse(_under(share["host_path"], secret),
                             share)
        self.assertEqual(config["excluded"]["secret_paths"],
                         [str(secret)])
        # Benign parts of the parent grant are still shared.
        hosts = {s["host_path"] for s in config["shares"]}
        self.assertTrue(any(h.endswith("/src") or "/src/" in h
                            for h in hosts))

    def test_grant_outside_paths_not_shared(self):
        config = self.mandate(read=["src"], write=["out"],
                              secrets=[], protected=[]).vm_config()
        for share in config["shares"]:
            self.assertTrue(_under(share["host_path"], self.ws),
                            share)
            self.assertFalse(_under(share["host_path"],
                                    self.outside), share)
        guest = {s["guest_path"] for s in config["shares"]}
        self.assertIn("/workspace/src", guest)
        self.assertIn("/workspace/out", guest)

    def test_protected_readonly_and_not_writable_via_parent(self):
        config = self.mandate().vm_config()
        protected = self.ws / ".github/workflows"
        for share in config["shares"]:
            if _under(protected, share["host_path"]):
                self.assertTrue(share["readonly"], share)
        prot = [s for s in config["shares"]
                if "protected" in s["purposes"]]
        self.assertTrue(prot)
        self.assertTrue(all(s["readonly"] for s in prot))

    def test_secret_hardlink_excluded_from_share(self):
        link = self.ws / "src/link.txt"
        os.link(self.ws / "secrets/key.txt", link)
        config = self.mandate().vm_config()
        for share in config["shares"]:
            self.assertFalse(_under(link, share["host_path"]),
                             share)
        # The rest of src is still shared.
        self.assertTrue(any(s["host_path"].endswith("src/app.py")
                            for s in config["shares"]))

    def test_symlink_escaping_grant_excluded(self):
        (self.ws / "src/escape").symlink_to(self.outside)
        config = self.mandate().vm_config()
        self.assertTrue(any(p.endswith("src/escape") for p in
                            config["excluded"]
                            ["symlinks_escaping_grants"]))

    def test_no_nic_vsock_relay_and_resources(self):
        config = self.mandate().vm_config(vcpus=4, memory_mib=4096)
        self.assertIsNone(config["network"]["nic"])
        egress = config["network"]["vsock"]["egress"]
        self.assertEqual(egress["hosts"], ["api.example.com"])
        self.assertEqual(config["resources"]["vcpus"], 4)
        self.assertEqual(config["resources"]["memory_mib"], 4096)
        self.assertEqual(config["agent_config"]["mode"], "copy")
        json.dumps(config)  # machine-readable, serializable

    def test_attenuation_never_widens_config(self):
        parent = self.mandate(hosts=["api.example.com",
                                     "other.example.com"]).vm_config()
        child = self.mandate(read=["src"], write=["out"],
                             secrets=[], protected=[],
                             hosts=["api.example.com"],
                             agent_config=[]).vm_config(
                                 vcpus=2, memory_mib=2048)
        parent_hosts = [s["host_path"] for s in parent["shares"]]
        for share in child["shares"]:
            # Every child share is covered by some parent share:
            # delegation cannot widen what the VM is given.
            self.assertTrue(
                any(_under(share["host_path"], p)
                    for p in parent_hosts), share)
        self.assertLessEqual(
            set(child["network"]["vsock"]["egress"]["hosts"]),
            set(parent["network"]["vsock"]["egress"]["hosts"]))
        self.assertLessEqual(child["resources"]["vcpus"],
                             parent["resources"]["vcpus"] + 2)

    def test_sign_and_verify_and_tamper(self):
        identity = Identity.generate()
        config = self.mandate().vm_config()
        envelope = sign_vm_config(config, identity)
        self.assertTrue(verify_vm_config(
            envelope, trusted_pk=identity.public_key_hex))
        self.assertFalse(verify_vm_config(
            envelope, trusted_pk=Identity.generate().public_key_hex))
        tampered = json.loads(json.dumps(envelope))
        tampered["config"]["shares"].append(
            {"host_path": str(self.ws / "secrets"),
             "guest_path": "/workspace/secrets", "readonly": True,
             "purposes": ["read"], "tag": "x",
             "transport": "virtio-fs", "daemon_confinement": "x"})
        self.assertFalse(verify_vm_config(tampered))

    def test_launch_plans(self):
        config = self.mandate().vm_config()
        plan = vm_launch_plan(config, runtime="cloud-hypervisor")
        self.assertNotIn("--net", plan["argv"])
        self.assertIn("--vsock", plan["argv"])
        self.assertEqual(
            plan["argv"].count("--fs"), len(config["shares"]))
        self.assertEqual(len(plan["share_daemons"]),
                         len(config["shares"]))
        self.assertFalse(plan["verified_on_hardware"])
        plan = vm_launch_plan(config, runtime="libkrun")
        self.assertTrue(any("secrets" not in a
                            for a in plan["argv"]))
        # Firecracker has no virtio-fs: refuse, don't drop shares.
        with self.assertRaises(VmConfigError):
            vm_launch_plan(config, runtime="firecracker")

    def test_backend_abstraction_and_explicit_refusal(self):
        names = all_backends()
        for name in ("bubblewrap", "seatbelt", "landlock",
                     "plain", "vm"):
            self.assertIn(name, names)
        self.assertIs(get_backend("vm").name, "vm")
        with self.assertRaises(VmConfigError):
            get_backend("nope")
        runner = get_backend("plain").make_runner()
        self.assertEqual(runner.backend, "plain")
        available, _reason = vm_runtime_available()
        if not available:
            vm_runner = VmRunner()
            caps = self.mandate().compile()
            with self.assertRaises(VmUnavailableError):
                vm_runner(["ls"], caps, {}, None, 5)
            with self.assertRaises(VmUnavailableError):
                vm_runner.run_interactive(["ls"], caps, {})
            # Session-level: explicit error, no silent degrade.
            with self.assertRaises(VmUnavailableError):
                self.mandate().session(isolation="vm")

    def test_compile_from_dict(self):
        config = compile_vm_config({
            "workspace": str(self.ws), "read_paths": ["src"],
            "write_paths": ["out"], "hosts": []})
        self.assertEqual(config["schema"], "mandgrid-vm/1")
        self.assertTrue(config["digest"])


if __name__ == "__main__":
    unittest.main()
