"""Exercise the release script against disposable Git repositories."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("release.py")
VERSION = "v0.1.0"
OLD_CORE = "v0.0.9"
DEPENDENTS = ("redis", "pgx", "integration")
TAGS = ("v0.1.0", "redis/v0.1.0", "pgx/v0.1.0")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.remote = self.root / "remote.git"
        self.repo.mkdir()
        self.git("init", "--bare", str(self.remote), cwd=self.root)
        self.git("init", "-b", "main", cwd=self.repo)
        self.git("config", "user.name", "Release Test")
        self.git("config", "user.email", "test@example.com")
        self.git("remote", "add", "origin", str(self.remote))
        (self.repo / "go.mod").write_text("module github.com/tohshi/authent\n\ngo 1.22\n")
        (self.repo / "authent.go").write_text("package authent\n")
        for module in DEPENDENTS:
            (self.repo / module).mkdir()
            (self.repo / module / "x.go").write_text(f'package {module}\n\nimport _ "github.com/tohshi/authent"\n')
            self.set_requirement(module, OLD_CORE)
        self.set_changelog("## v0.1.0 - 2026-11-29\n### Added\n- Passkeys\n\n## v0.0.9 - 2026-01-01\n- Older\n")
        self.commit()
        self.env = os.environ.copy()
        self.env.update(GITHUB_REF="refs/heads/main", GITHUB_SHA=self.sha(), GOFLAGS="-mod=mod", GOPROXY="off")

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git", *args], cwd=cwd or self.repo, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout.strip()

    def sha(self):
        return self.git("rev-parse", "HEAD")

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-m", "fixture")
        self.git("push", "origin", "main")
        if hasattr(self, "env"):
            self.env["GITHUB_SHA"] = self.sha()

    def set_changelog(self, text):
        (self.repo / "CHANGELOG.md").write_text("# Changelog\n\n" + text)

    def set_requirement(self, module, version):
        (self.repo / module / "go.mod").write_text(
            f"module github.com/tohshi/authent/{module}\n\ngo 1.22\n\n"
            f"require github.com/tohshi/authent {version}\n\n"
            "replace github.com/tohshi/authent => ../\n"
        )

    def prepare(self):
        for module in DEPENDENTS:
            self.set_requirement(module, VERSION)
        self.commit()

    def run_release(self, command, version=VERSION):
        return subprocess.run(
            [sys.executable, str(SCRIPT), command, version], cwd=self.repo,
            env=self.env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def remote_tags(self):
        return self.git("ls-remote", "--tags", "origin")

    def tagged_commits(self):
        tags = {}
        for line in self.remote_tags().splitlines():
            sha, ref = line.split("\t", 1)
            if ref.endswith("^{}"):
                tags[ref.removeprefix("refs/tags/").removesuffix("^{}")] = sha
        return tags

    def notes(self):
        return (self.root / "release-notes.md").read_text()

    def fake_gh(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        gh = bindir / "gh"
        gh.write_text("""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
args = sys.argv[1:]
state = Path(os.environ['GH_STATE'])
draft = os.environ.get('GH_DRAFT') == '1'
if args[:2] == ['release', 'view']:
    if state.exists() or draft:
        print(json.dumps({'tagName': os.environ['RELEASE_VERSION'], 'isDraft': draft,
                          'body': state.read_text() if state.exists() else ''}))
        raise SystemExit(0)
    raise SystemExit(1)
if args[:2] in (['release', 'create'], ['release', 'edit']):
    phase = args[1]
    fail_once = os.environ.get('GH_FAIL_' + phase.upper() + '_ONCE')
    if fail_once and not Path(fail_once).exists():
        Path(fail_once).write_text('failed')
        raise SystemExit(1)
    state.write_text(Path(args[args.index('--notes-file') + 1]).read_text())
    raise SystemExit(0)
raise SystemExit(2)
""")
        gh.chmod(0o755)
        self.env["PATH"] = str(bindir) + os.pathsep + self.env["PATH"]
        self.env["GH_STATE"] = str(self.root / "release-notes.md")
        self.env["RELEASE_VERSION"] = VERSION

    def publish(self):
        result = self.run_release("publish")
        self.assertEqual(result.returncode, 0, result.stderr)

    def use_fresh_clone(self):
        fresh = self.root / "fresh"
        self.git("clone", "--branch", "main", str(self.remote), str(fresh), cwd=self.root)
        self.repo = fresh

    def test_detect_only_reports_a_new_changie_version(self):
        base = self.sha()
        changes = self.repo / ".changes"
        unreleased = changes / "unreleased"
        unreleased.mkdir(parents=True)
        (unreleased / "feature.yaml").write_text("kind: Added\nbody: Passkeys\n")
        self.commit()
        result = self.run_release("detect", base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

        release = changes / f"{VERSION}.md"
        release.write_text("## v0.1.0\n- Passkeys\n")
        self.commit()
        result = self.run_release("detect", base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), VERSION)

        base = self.sha()
        release.write_text("## v0.1.0\n- Updated release notes\n")
        self.commit()
        result = self.run_release("detect", base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_detect_rejects_multiple_new_versions(self):
        base = self.sha()
        changes = self.repo / ".changes"
        changes.mkdir()
        for version in (OLD_CORE, VERSION):
            (changes / f"{version}.md").write_text(f"## {version}\n- Changes\n")
        self.commit()
        result = self.run_release("detect", base)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at most one release", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_detect_rejects_a_push_with_commits_after_preparation(self):
        base = self.sha()
        changes = self.repo / ".changes"
        changes.mkdir()
        (changes / f"{VERSION}.md").write_text(f"## {VERSION}\n- Passkeys\n")
        self.commit()
        (self.repo / "docs.md").write_text("Documentation\n")
        self.commit()
        result = self.run_release("detect", base)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tip commit", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_prepare_points_every_dependent_at_the_version(self):
        result = self.run_release("prepare")
        self.assertEqual(result.returncode, 0, result.stderr)
        for module in DEPENDENTS:
            with self.subTest(module=module):
                self.assertIn(f"github.com/tohshi/authent {VERSION}", (self.repo / module / "go.mod").read_text())
        self.commit()
        result = self.run_release("check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_check_rejects_invalid_version_and_missing_notes(self):
        self.prepare()
        self.assertNotEqual(self.run_release("check", "v1.0.0").returncode, 0)
        for text in ("## v0.0.9\n- Old\n", "## v0.1.0\n", "## v0.1.0\n- One\n## v0.1.0\n- Two\n"):
            with self.subTest(text=text):
                self.set_changelog(text)
                self.commit()
                result = self.run_release("check")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("CHANGELOG.md", result.stderr)
        self.assertEqual(self.remote_tags(), "")

    def test_check_requires_every_dependent_to_require_the_version(self):
        self.prepare()
        for module in DEPENDENTS:
            with self.subTest(module=module):
                self.set_requirement(module, OLD_CORE)
                self.commit()
                result = self.run_release("check")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{module}/go.mod", result.stderr)
                self.set_requirement(module, VERSION)
                self.commit()
        self.assertEqual(self.run_release("check").returncode, 0)

    def test_check_rejects_an_older_changelog_version(self):
        self.prepare()
        old_changelog = (self.repo / "CHANGELOG.md").read_text()
        self.set_changelog("## v0.1.1\n- Newer\n\n" + old_changelog)
        self.commit()
        result = self.run_release("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("latest version in CHANGELOG.md", result.stderr)

    def test_check_rejects_unreleased_notes_but_allows_gitkeep(self):
        self.prepare()
        unreleased = self.repo / ".changes" / "unreleased"
        unreleased.mkdir(parents=True)
        (unreleased / ".gitkeep").touch()
        self.commit()
        result = self.run_release("check")
        self.assertEqual(result.returncode, 0, result.stderr)

        (unreleased / "feature.yaml").write_text("kind: Added\nbody: Passkeys\n")
        self.commit()
        result = self.run_release("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("feature.yaml", result.stderr)

    def test_check_parses_require_directive_only(self):
        self.prepare()
        (self.repo / "redis" / "go.mod").write_text(
            "module github.com/tohshi/authent/redis\n\n"
            "exclude (\n    github.com/tohshi/authent v0.1.0\n)\n"
        )
        self.commit()
        result = self.run_release("check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("redis/go.mod", result.stderr)

    def test_publish_tags_every_module_at_one_commit(self):
        self.prepare()
        self.fake_gh()
        self.publish()
        tags = self.tagged_commits()
        self.assertEqual(tags, {name: self.sha() for name in TAGS})
        notes = self.notes()
        self.assertIn("- Passkeys", notes)
        self.assertNotIn("- Older", notes)
        self.assertIn("Redis module tag: `redis/v0.1.0`", notes)
        self.assertIn("pgx module tag: `pgx/v0.1.0`", notes)
        before = self.remote_tags()
        self.publish()
        self.assertEqual(self.remote_tags(), before)
        self.assertEqual(self.notes(), notes)

    def test_publish_pushes_no_tag_when_one_is_rejected(self):
        self.prepare()
        hook = self.remote / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\nif grep -q refs/tags/pgx/; then exit 1; fi\n")
        hook.chmod(0o755)
        self.fake_gh()
        self.assertNotEqual(self.run_release("publish").returncode, 0)
        self.assertEqual(self.remote_tags(), "")
        self.assertFalse((self.root / "release-notes.md").exists())

    def test_publish_rejects_tag_on_another_commit(self):
        self.prepare()
        self.fake_gh()
        for name in TAGS:
            with self.subTest(tag=name):
                self.git("tag", "-a", name, "-m", "old")
                self.git("push", "origin", name)
                before = self.remote_tags()
                (self.repo / "new.txt").write_text(name)
                self.commit()
                result = self.run_release("publish")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertEqual(self.remote_tags(), before)
                self.git("push", "origin", f":refs/tags/{name}")
                self.git("tag", "-d", name)

    def test_publish_rejects_draft_release(self):
        self.prepare()
        self.fake_gh()
        self.env["GH_DRAFT"] = "1"
        result = self.run_release("publish")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("draft", result.stderr.lower())
        self.assertEqual(self.remote_tags(), "")

    def test_publish_recovers_from_release_creation_failure(self):
        self.prepare()
        self.fake_gh()
        self.env["GH_FAIL_CREATE_ONCE"] = str(self.root / "create-failed")
        self.assertNotEqual(self.run_release("publish").returncode, 0)
        tags = self.remote_tags()
        self.assertEqual(set(self.tagged_commits()), set(TAGS))
        self.assertFalse((self.root / "release-notes.md").exists())
        self.use_fresh_clone()
        self.publish()
        self.assertEqual(self.remote_tags(), tags)
        self.assertIn("- Passkeys", self.notes())
        self.assertIn("pgx module tag: `pgx/v0.1.0`", self.notes())

    def test_publish_completes_a_partial_release(self):
        self.prepare()
        self.git("tag", "-a", VERSION, "-m", "core")
        self.git("push", "origin", VERSION)
        self.fake_gh()
        (self.root / "release-notes.md").write_text("## v0.1.0\n- Passkeys\n")
        self.publish()
        self.assertEqual(self.tagged_commits(), {name: self.sha() for name in TAGS})
        notes = self.notes()
        self.assertEqual(notes.count("Redis module tag"), 1)
        self.assertEqual(notes.count("pgx module tag"), 1)


if __name__ == "__main__":
    unittest.main()
