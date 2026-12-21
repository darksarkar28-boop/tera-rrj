"""Exercise changed standalone feature crates without adding shared manifest conflicts."""

import argparse
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tomllib

CONTRACT = re.compile(r"scripts/ci/test_r34_f[0-9]{2}_contract\.py")
FEATURE = re.compile(r"feat/r34-f([0-9]{2})(?:-.+)?")
OID = re.compile(r"[0-9a-f]{40,64}")
CARGO_REPORT = re.compile(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored;")

class EvidenceError(Exception):
    pass


def select(root, paths, head_ref):
    manifests = set()
    contracts = set()
    for path in paths:
        rel = PurePosixPath(path)
        if rel.is_absolute() or ".." in rel.parts:
            raise EvidenceError("Invalid diff path")
        if CONTRACT.fullmatch(path):
            item = root / rel
            if item.is_file() and not item.is_symlink():
                contracts.add(rel)
        for folder in rel.parents:
            if folder == PurePosixPath("."):
                break  # Shared workspace checks are separate.
            manifest = root / folder / "Cargo.toml"
            if not manifest.exists():
                continue
            if not manifest.is_relative_to(root) or manifest.resolve() != manifest:
                raise EvidenceError("Linked Cargo manifest is not supported")
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
            package = data.get("package", {})
            if "workspace" in data and package.get("name", "").startswith("tera-rrj-"):
                manifests.add(manifest.relative_to(root))
            break
    feature = FEATURE.fullmatch(head_ref)
    if feature:
        expected = PurePosixPath(f"scripts/ci/test_r34_f{feature[1]}_contract.py")
        if expected not in contracts or not manifests:
            raise EvidenceError(f"{head_ref} needs a changed standalone feature crate and its tracked contract test")
    return sorted(manifests), sorted(contracts)


def cargo_counts(log):
    reports = CARGO_REPORT.findall(log)
    if (not reports or not any(int(passed) for _, passed, _, _ in reports)
            or any(state != "ok" or int(failed) or int(ignored)
                   for state, _, failed, ignored in reports)):
        raise EvidenceError("Cargo must report at least one passing test and no failures or ignored tests")


def python_counts(log):
    found = re.search(r"^Ran ([0-9]+) tests? in ", log, flags=re.M)
    if not found or int(found[1]) == 0 or not re.search(r"^OK$", log, flags=re.M):
        raise EvidenceError("The feature contract suite must pass at least one test and have no skips")


def run(command, root, *, capture=False):
    print("+", " ".join(map(str, command)), flush=True)
    if not capture:
        subprocess.run(command, cwd=root, check=True)
        return ""
    result = subprocess.run(command, cwd=root, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--head-ref", default="")
    parser.add_argument("--list", action="store_true", help="Print selected checks without running them")
    args = parser.parse_args()
    if not (OID.fullmatch(args.base) and OID.fullmatch(args.head)):
        parser.error("Both revisions must be immutable commit IDs")
    root = Path(__file__).resolve().parents[2]
    try:
        paths = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-only", "-z", f"{args.base}...{args.head}", "--"],
            cwd=root,
        ).decode("utf-8").split("\0")
        manifests, contracts = select(root, filter(None, paths), args.head_ref)
        print(f"Selected {len(manifests)} standalone crate(s) and {len(contracts)} contract suite(s).")
        for manifest in manifests:
            print(manifest.as_posix())
            if args.list:
                continue
            pinned = ["--locked"] if (root / manifest.parent / "Cargo.lock").is_file() else []
            if not pinned:
                print("No standalone Cargo.lock; this check uses current dependency resolution.")
            flag = ["--manifest-path", manifest.as_posix()]
            run(["cargo", "fmt", *flag, "--", "--check"], root)
            run(["cargo", "clippy", *pinned, *flag, "--all-targets", "--", "-D", "warnings"], root)
            cargo_counts(run(["cargo", "test", *pinned, *flag], root, capture=True))
        for contract in contracts:
            print(contract.as_posix())
            if not args.list:
                python_counts(run([sys.executable, "-m", "unittest", "discover", "-s",
                                   "scripts/ci", "-p", contract.name], root, capture=True))
        return 0
    except (EvidenceError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Standalone feature checks failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
