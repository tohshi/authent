"""Select CI checks from the paths changed in a push or pull request."""

import os
from pathlib import PurePosixPath
import subprocess
import sys


GO_CHECKS = {"root_tests", "root_lint", "fuzz", "integration", "consumer"}
ALL_CHECKS = GO_CHECKS | {"tooling", "workflows", "dependency"}
MODULE_FILES = {"go.mod", "go.sum", "go.work", "go.work.sum"}
CI_FILES = {
    ".github/workflows/ci.yml",
    ".github/scripts/ci_scope.py",
    ".github/scripts/test_ci_scope.py",
}


def checks_for(path):
    file = PurePosixPath(path)
    root = file.parts[0]

    # These files can change which checks run or how any job executes.
    if path in CI_FILES:
        return ALL_CHECKS
    if root in {"docs", ".changes"} or (len(file.parts) == 1 and file.suffix == ".md"):
        return set()
    if path in {"LICENSE", ".gitignore", ".gitmessage", ".changie.yaml", ".github/PULL_REQUEST_TEMPLATE.md"}:
        return set()
    if path.startswith(".github/ISSUE_TEMPLATE/"):
        return set()
    if path == "scripts/fuzz.sh":
        return {"fuzz"}
    if path == ".golangci.yml":
        return {"root_lint", "integration"}
    if path == ".github/scripts/check-adapter-consumer.sh":
        return {"consumer"}
    if path == ".github/workflows/release.yml":
        return {"tooling", "workflows"}
    if path.startswith(".github/workflows/") or path == ".github/zizmor.yml":
        return {"workflows"}
    if path.startswith(".github/scripts/"):
        return {"tooling"}
    if path == ".github/dependabot.yml":
        return {"dependency"}

    # Nested Go modules consume the root, while root tests build only the root.
    if root in {"pgx", "redis"}:
        checks = {"integration", "consumer"}
    elif root == "integration":
        checks = {"integration"}
    elif file.name.endswith("_test.go") or "testdata" in file.parts:
        checks = {"root_tests", "root_lint", "fuzz"}
    else:
        checks = GO_CHECKS.copy()
        if path == "go.mod":
            checks.add("workflows")  # Workflow lint installs the root Go version.
    if file.name in MODULE_FILES:
        checks.add("dependency")
    return checks


def selected_checks(base):
    if not base or base == "0" * 40:
        return ALL_CHECKS
    # Treat renames as a deletion and an addition, checking both locations.
    paths = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"])
    selected = set()
    for path in paths.split(b"\0"):
        if path:
            selected.update(checks_for(os.fsdecode(path)))
    return selected


if __name__ == "__main__":
    selected = selected_checks(sys.argv[1])
    for check in sorted(ALL_CHECKS):
        print(f"{check}={str(check in selected).lower()}")
