#!/usr/bin/env python3
"""Prepare, check and publish the root module and its adapters together."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT_MODULE = "github.com/tohshi/authent"
ADAPTERS = {"redis": "Redis", "pgx": "pgx"}
# Nested modules that require the root module. Only the adapters are tagged.
DEPENDENTS = (*ADAPTERS, "integration")
VERSION_RE = re.compile(r"v0\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
HEADING_RE = re.compile(r"^## (v[0-9]+\.[0-9]+\.[0-9]+)(?:\s|$)")


class ReleaseError(Exception):
    pass


def run(*args, check=True, cwd=None):
    result = subprocess.run(args, text=True, capture_output=True, cwd=cwd)
    if check and result.returncode:
        raise ReleaseError(f"{' '.join(args)} failed: {result.stderr.strip()}")
    return result


def tags_for(version):
    return (version, *(f"{adapter}/{version}" for adapter in ADAPTERS))


def marker(adapter, version):
    return f"{ADAPTERS[adapter]} module tag: `{adapter}/{version}`"


def validate_version(version):
    if not VERSION_RE.fullmatch(version):
        raise ReleaseError("version must be a v0.x.y tag without a prerelease suffix")


def source_commit():
    branch = os.environ.get("GITHUB_REF") or f"refs/heads/{run('git', 'branch', '--show-current').stdout.strip()}"
    if branch != "refs/heads/main":
        raise ReleaseError("release must run from main")
    commit = run("git", "rev-parse", "HEAD").stdout.strip()
    expected = os.environ.get("GITHUB_SHA")
    if expected and expected != commit:
        raise ReleaseError("checkout does not match GITHUB_SHA")
    if run("git", "status", "--porcelain").stdout.strip():
        raise ReleaseError("checkout has uncommitted changes")
    return commit


def notes_for(version):
    path = Path("CHANGELOG.md")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ReleaseError(f"CHANGELOG.md cannot be read: {exc}") from exc
    headings = [(i, match.group(1)) for i, line in enumerate(lines) if (match := HEADING_RE.match(line))]
    starts = [i for i, heading_version in headings if heading_version == version]
    if len(starts) != 1:
        raise ReleaseError(f"CHANGELOG.md must have exactly one {version} section")
    if headings[0][1] != version:
        raise ReleaseError(f"{version} must be the latest version in CHANGELOG.md")
    start = starts[0]
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    section = lines[start:end]
    if not any(line.strip() and not line.lstrip().startswith("#") for line in section[1:]):
        raise ReleaseError(f"CHANGELOG.md {version} section has no changes")
    return "\n".join(section).strip() + "\n"


def detect(base):
    added = run(
        "git", "diff", "--no-renames", "--name-only", "--diff-filter=A",
        base, "HEAD", "--", ".changes/v*.md",
    ).stdout
    versions = [Path(path).stem for path in added.splitlines() if Path(path).parent == Path(".changes")]
    if not versions:
        return
    if len(versions) != 1:
        raise ReleaseError("a push to main must prepare at most one release")
    version = versions[0]
    validate_version(version)
    version_file = f".changes/{version}.md"
    added_at_head = run(
        "git", "diff", "--no-renames", "--name-only", "--diff-filter=A",
        "HEAD^", "HEAD", "--", version_file,
    ).stdout
    if not added_at_head:
        raise ReleaseError(f"{version_file} must be added by the tip commit of the push")
    print(version)


def check_requirement(module, version):
    path = f"{module}/go.mod"
    try:
        mod = json.loads(run("go", "mod", "edit", "-json", path).stdout)
    except (ValueError, KeyError) as exc:
        raise ReleaseError(f"{path} is invalid: {exc}") from exc
    required = [entry["Version"] for entry in mod.get("Require") or [] if entry["Path"] == ROOT_MODULE]
    if required != [version]:
        raise ReleaseError(f"{path} must require {ROOT_MODULE} {version}; run release.py prepare {version}")


def remote_tags(version):
    output = run("git", "ls-remote", "--tags", "origin").stdout
    refs = {}
    for line in output.splitlines():
        sha, ref = line.split("\t", 1)
        refs[ref] = sha
    tags = {}
    for name in tags_for(version):
        ref = f"refs/tags/{name}"
        tags[name] = refs.get(f"{ref}^{{}}", refs.get(ref))
    return tags


def existing_release(version):
    existing = run("gh", "release", "view", version, "--json", "tagName,isDraft,body", check=False)
    if existing.returncode:
        return None
    release = json.loads(existing.stdout)
    if release.get("tagName") != version:
        raise ReleaseError(f"GitHub Release for {version} has an unexpected tag")
    if release.get("isDraft") is not False:
        raise ReleaseError(f"GitHub Release for {version} is a draft or has unknown status; publish or delete it manually")
    return release


def write_release_notes(version, notes, create):
    with tempfile.TemporaryDirectory() as temp_dir:
        notes_file = Path(temp_dir) / "notes.md"
        notes_file.write_text(notes, encoding="utf-8")
        if create:
            run("gh", "release", "create", version, "--verify-tag", "--title", version, "--notes-file", str(notes_file))
        else:
            run("gh", "release", "edit", version, "--notes-file", str(notes_file))


def prepare(version):
    """Point the nested modules at version before it is published.

    Their relative replace directives keep builds and go mod tidy working
    until the tags exist.
    """
    validate_version(version)
    for module in DEPENDENTS:
        run("go", "mod", "edit", f"-require={ROOT_MODULE}@{version}", cwd=module)
        run("go", "mod", "tidy", cwd=module)
    notes_for(version)


def check(version):
    validate_version(version)
    commit = source_commit()
    notes = notes_for(version)
    pending = sorted(p.name for p in Path(".changes/unreleased").glob("*") if p.name != ".gitkeep")
    if pending:
        raise ReleaseError(f"batch the remaining unreleased notes before publishing: {', '.join(pending)}")
    for module in DEPENDENTS:
        check_requirement(module, version)
    tags = remote_tags(version)
    for name, sha in tags.items():
        if sha is not None and sha != commit:
            raise ReleaseError(f"{name} already points to another commit")
    missing = [name for name, sha in tags.items() if sha is None]
    return commit, notes, missing


def publish(version):
    commit, notes, missing = check(version)
    release = existing_release(version)
    if missing:
        for name in missing:
            run(
                "git", "-c", "user.name=github-actions[bot]",
                "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                "tag", "-f", "-a", name, "-m", f"Release {name}", commit,
            )
        # One atomic push, so the root module is never published without
        # the adapters that were released with it.
        run("git", "push", "--atomic", "origin", *(f"refs/tags/{name}" for name in missing))
    body = notes if release is None else release.get("body") or ""
    absent = [marker(adapter, version) for adapter in ADAPTERS if marker(adapter, version) not in body]
    if release is None or absent:
        write_release_notes(version, body.rstrip() + "\n\n" + "\n".join(absent) + "\n", create=release is None)


def main():
    usage = "usage: release.py prepare|check|publish VERSION or release.py detect BASE"
    if len(sys.argv) != 3:
        raise ReleaseError(usage)
    command, version = sys.argv[1:]
    if command == "detect":
        detect(version)
        return
    actions = {"prepare": prepare, "check": check, "publish": publish}
    if command not in actions:
        raise ReleaseError(usage)
    actions[command](version)
    print(f"{command} {version}: complete")


if __name__ == "__main__":
    try:
        main()
    except ReleaseError as exc:
        print(f"release: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
