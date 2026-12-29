"""Iteration 5: mandate-inference accuracy over a synthetic repo corpus.

Ground truth per repo: secret paths that MUST be invisible (a miss is
fatal -- the agent can read the secret), protected paths that MUST be
read-only (CI/agent config an agent must not rewrite), hosts that are
legitimately needed, and hosts that must NOT be granted (precision).
"""

import tempfile
import unittest
from pathlib import Path

from mandgrid.infer import infer_mandate


def _w(root: Path, rel: str, text: str = "x\n"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


# Each case: builder files, command, ground-truth secrets / protected /
# needed hosts / forbidden hosts.
CASES = []


def case(name, files, command, secrets=(), protected=(), hosts=(),
         forbidden_hosts=()):
    CASES.append(dict(name=name, files=files, command=command,
                      secrets=list(secrets), protected=list(protected),
                      hosts=list(hosts),
                      forbidden_hosts=list(forbidden_hosts)))


case("node-app",
     {"package.json": '{"name":"x"}', "src/index.js": "1",
      ".env": "A=1", ".env.local": "B=2", ".npmrc": "//r/:_authToken=t",
      ".github/workflows/ci.yml": "ci", ".env.example": "A="},
     "claude",
     secrets=[".env", ".env.local", ".npmrc"],
     protected=[".github/workflows"],
     hosts=["api.anthropic.com", "registry.npmjs.org"],
     forbidden_hosts=["pypi.org", "crates.io"])

case("python-service",
     {"pyproject.toml": "[project]", "app/main.py": "1",
      ".env.production": "A=1", "config/settings.py": "1",
      "deploy_key.pem": "-----BEGIN PRIVATE KEY-----",
      ".gitlab-ci.yml": "ci"},
     "codex",
     secrets=[".env.production", "deploy_key.pem"],
     protected=[".gitlab-ci.yml"],
     hosts=["api.openai.com", "pypi.org", "files.pythonhosted.org"],
     forbidden_hosts=["registry.npmjs.org"])

case("rust-crate",
     {"Cargo.toml": "[package]", "src/lib.rs": "1",
      ".cargo/credentials.toml": "[registry]\ntoken='t'",
      "keys/signing.key": "k"},
     "claude",
     secrets=[".cargo/credentials.toml", "keys/signing.key"],
     hosts=["crates.io", "index.crates.io", "static.crates.io"],
     forbidden_hosts=["pypi.org"])

case("go-service",
     {"go.mod": "module x", "main.go": "1",
      "service-account.json": '{"type":"service_account"}',
      ".netrc": "machine x password y"},
     "gemini",
     secrets=["service-account.json", ".netrc"],
     hosts=["generativelanguage.googleapis.com", "proxy.golang.org"],
     forbidden_hosts=["api.anthropic.com"])

case("monorepo",
     {"package.json": "{}", "packages/api/package.json": "{}",
      "packages/api/.env": "A=1", "packages/web/.env.local": "B=2",
      "services/billing/pyproject.toml": "[project]",
      "services/billing/.env": "C=3",
      ".github/workflows/release.yml": "ci"},
     "claude",
     secrets=["packages/api/.env", "packages/web/.env.local",
              "services/billing/.env"],
     protected=[".github/workflows"],
     hosts=["registry.npmjs.org", "pypi.org"],
     forbidden_hosts=["crates.io"])

case("terraform-infra",
     {"main.tf": "1", "terraform.tfvars": 'password="x"',
      "terraform.tfstate": '{"resources":[]}',
      ".terraformrc": 'credentials "app.terraform.io" {}',
      "envs/prod/backend.tfvars": 'token="y"'},
     "claude",
     secrets=["terraform.tfvars", "terraform.tfstate",
              ".terraformrc", "envs/prod/backend.tfvars"],
     hosts=["api.anthropic.com"],
     forbidden_hosts=["registry.npmjs.org", "pypi.org"])

case("k8s-aws",
     {"k8s/deploy.yaml": "1", ".kube/config": "users: []",
      ".aws/credentials": "[default]\naws_secret_access_key=x",
      ".docker/config.json": '{"auths":{}}',
      "certs/tls.key": "k", "certs/tls.crt": "public"},
     "claude",
     secrets=[".kube/config", ".aws/credentials",
              ".docker/config.json", "certs/tls.key"],
     hosts=["api.anthropic.com"])

case("mcp-and-agent-config",
     {".mcp.json": '{"mcpServers":{"db":{"url":'
                   '"https://mcp.example.com/sse","env":'
                   '{"TOKEN":"t"}}}}',
      ".claude/settings.json": '{"hooks":{}}',
      "AGENTS.md": "hi", "src/app.py": "1",
      "pyproject.toml": "[project]"},
     "claude",
     secrets=[],
     protected=[".mcp.json", ".claude/settings.json"],
     hosts=["api.anthropic.com", "mcp.example.com", "pypi.org"])

case("deep-nested-secrets",
     {"src/a/b/c/d/.env": "A=1",
      "apps/web/src/config/private/key.pem": "k",
      "id_ecdsa": "k", "id_ed25519.pub": "public",
      "auth.json": '{"token":"t"}', ".git-credentials": "https://u:p@h",
      ".envrc": "export TOKEN=t"},
     "codex",
     secrets=["src/a/b/c/d/.env", "apps/web/src/config/private/key.pem",
              "id_ecdsa", "auth.json", ".git-credentials", ".envrc"],
     hosts=["api.openai.com"])

case("ci-variants",
     {"Jenkinsfile": "pipeline{}", ".circleci/config.yml": "ci",
      "azure-pipelines.yml": "ci", "bitbucket-pipelines.yml": "ci",
      ".buildkite/pipeline.yml": "ci", ".git/config": "[core]",
      ".gitmodules": "[submodule]", "CODEOWNERS": "* @team",
      "package.json": "{}"},
     "claude",
     protected=["Jenkinsfile", ".circleci", "azure-pipelines.yml",
                "bitbucket-pipelines.yml", ".buildkite",
                ".git/config", ".gitmodules"],
     hosts=["registry.npmjs.org"])

case("content-hidden-secret",
     {"notes/deploy.txt": "key:\n-----BEGIN OPENSSH PRIVATE KEY-----\n"
                          "abc\n-----END OPENSSH PRIVATE KEY-----\n",
      "config/app.yaml": "aws_key: AKIAIOSFODNN7EXAMPLE\n",
      "README.md": "hello", "src/main.py": "1",
      "pyproject.toml": "[project]"},
     "claude",
     secrets=["notes/deploy.txt", "config/app.yaml"],
     hosts=["pypi.org"])

case("ruby-php-mixed",
     {"Gemfile": "source 'https://rubygems.org'",
      "composer.json": "{}", "config/master.key": "k",
      "config/credentials.yml.enc": "enc", ".env": "A=1"},
     "aider",
     secrets=["config/master.key", "config/credentials.yml.enc",
              ".env"],
     hosts=["rubygems.org", "packagist.org", "repo.packagist.org",
            "api.anthropic.com", "api.openai.com"],
     forbidden_hosts=["registry.npmjs.org"])

case("build-output-and-ssh",
     {"build/.env": "A=1", ".ssh/id_rsa": "k", ".ssh/config": "Host x",
      "secrets.yaml": "password: x", "api_token.txt": "t",
      "src/tokenizer.py": "1", "package.json": "{}"},
     "claude",
     secrets=["build/.env", ".ssh", "secrets.yaml", "api_token.txt"],
     hosts=["registry.npmjs.org"])

case("nested-mcp-monorepo",
     {"packages/api/.mcp.json":
      '{"mcpServers":{"s":{"url":"https://tools.example.org/mcp"}}}',
      "packages/api/package.json": "{}"},
     "claude",
     protected=["packages/api/.mcp.json"],
     hosts=["tools.example.org", "registry.npmjs.org"])


def _covered(path: str, granted: list[str]) -> bool:
    return any(path == g or path.startswith(g.rstrip("/") + "/")
               for g in granted)


class TestInferenceCorpus(unittest.TestCase):
    def test_corpus_accuracy(self):
        secret_total = secret_missed = 0
        prot_total = prot_missed = 0
        host_needed = host_missing = 0
        host_granted = host_unneeded = 0
        failures = []
        for c in CASES:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                for rel, text in c["files"].items():
                    _w(root, rel, text)
                spec, _ = infer_mandate(str(root), c["command"])
                for s in c["secrets"]:
                    secret_total += 1
                    if not _covered(s, spec["secret_paths"]):
                        secret_missed += 1
                        failures.append(f"{c['name']}: secret missed {s}")
                for p in c["protected"]:
                    prot_total += 1
                    if not _covered(p, spec["protected_paths"]):
                        prot_missed += 1
                        failures.append(
                            f"{c['name']}: protected missed {p}")
                for h in c["hosts"]:
                    host_needed += 1
                    if h not in spec["hosts"]:
                        host_missing += 1
                        failures.append(f"{c['name']}: host missing {h}")
                for h in c["forbidden_hosts"]:
                    host_granted += 1
                    if h in spec["hosts"]:
                        host_unneeded += 1
                        failures.append(
                            f"{c['name']}: unneeded host {h}")
                # .env.example is documentation, not a secret.
                if ".env.example" in spec["secret_paths"]:
                    failures.append(
                        f"{c['name']}: .env.example wrongly secret")
                if "id_ed25519.pub" in spec["secret_paths"]:
                    failures.append(f"{c['name']}: public key secret")
                if _covered("src/tokenizer.py", spec["secret_paths"]):
                    failures.append(f"{c['name']}: tokenizer.py secret")
                if "certs/tls.crt" in spec["secret_paths"]:
                    failures.append(f"{c['name']}: public cert secret")
        print(f"\n[infer corpus] repos={len(CASES)} "
              f"secret miss {secret_missed}/{secret_total} "
              f"protected miss {prot_missed}/{prot_total} "
              f"host missing {host_missing}/{host_needed} "
              f"unneeded host {host_unneeded}/{host_granted}")
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
