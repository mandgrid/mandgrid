"""Repo-root demo shim; the real demo ships in the package.

    mandgrid demo            # after pip install
    PYTHONPATH=src python3 demo.py   # from a source checkout
"""
from mandgrid.demo import run_demo

if __name__ == "__main__":
    raise SystemExit(run_demo())
