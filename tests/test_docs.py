"""Documentation examples must actually run.

Every ```python block in docs-site/ is executed in a fixture
workspace (src/app.py, secrets/key.txt, out/), every ```json block
must parse, and every runnable ```bash line starting with `mandgrid`
is executed via the CLI (lines needing a real agent, a live hosted
service, or a long-running server are skipped and counted).
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PRODUCT = Path(__file__).resolve().parents[1]
DOCS = PRODUCT.parent / "docs-site"
BLOCK = re.compile(r"```(python|bash|json)\n(.*?)```", re.S)
SKIP_BASH = ("claude", "--hosted", "hosted-serve")


def fixture(root: Path) -> None:
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "secrets").mkdir()
    (root / "secrets" / "key.txt").write_text("demo-secret-value\n")
    (root / "out").mkdir()
    examples = PRODUCT / "examples"
    if examples.exists() and not (root / "examples").exists():
        os.symlink(examples, root / "examples")


@unittest.skipUnless(DOCS.exists(), "docs-site not in this checkout")
class TestDocsExamples(unittest.TestCase):
    def blocks(self):
        for path in sorted(DOCS.rglob("*.md")):
            for lang, code in BLOCK.findall(path.read_text()):
                yield path, lang, code

    def test_python_examples_run(self):
        count = 0
        for path, lang, code in self.blocks():
            if lang != "python":
                continue
            count += 1
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                fixture(root)
                cwd = os.getcwd()
                os.chdir(root)
                try:
                    exec(compile(code, f"{path.name}:example", "exec"),
                         {"__name__": "__main__"})
                except Exception as e:  # noqa: BLE001
                    self.fail(f"{path.relative_to(DOCS)} python "
                              f"example failed: {e!r}\n{code}")
                finally:
                    os.chdir(cwd)
        self.assertGreaterEqual(count, 10)
        print(f"[docs] python examples executed: {count}")

    def test_json_examples_parse(self):
        count = 0
        for path, lang, code in self.blocks():
            if lang == "json":
                count += 1
                json.loads(code)
        self.assertGreaterEqual(count, 1)
        print(f"[docs] json examples parsed: {count}")

    def test_bash_examples_run(self):
        ran = skipped = 0
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PRODUCT / "src")
        for path in sorted(DOCS.rglob("*.md")):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                fixture(root)
                for lang, code in BLOCK.findall(path.read_text()):
                    if lang != "bash":
                        continue
                    for line in code.splitlines():
                        line = line.strip()
                        if not line.startswith("mandgrid "):
                            continue
                        if any(s in line for s in SKIP_BASH):
                            skipped += 1
                            continue
                        ran += 1
                        argv = [sys.executable, "-m", "mandgrid.cli",
                                *line.split()[1:]]
                        proc = subprocess.run(
                            argv, cwd=root, env=env, timeout=60,
                            capture_output=True, text=True)
                        self.assertEqual(
                            proc.returncode, 0,
                            f"{path.name}: {line}\n{proc.stderr}")
        self.assertGreaterEqual(ran, 8)
        print(f"[docs] bash examples executed: {ran}, "
              f"skipped (agent/hosted/server): {skipped}")


if __name__ == "__main__":
    unittest.main()
