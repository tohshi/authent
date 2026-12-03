"""Cover which CI jobs run for representative changes."""

import unittest

from ci_scope import ALL_CHECKS, GO_CHECKS, checks_for, selected_checks


class CIScopeTests(unittest.TestCase):
    def test_maintenance_changes_skip_unrelated_go_checks(self):
        cases = {
            "README.md": set(),
            "docs/http.md": set(),
            ".github/workflows/release.yml": {"tooling", "workflows"},
            ".github/scripts/release.py": {"tooling"},
            ".github/scripts/check-adapter-consumer.sh": {"consumer"},
            "scripts/fuzz.sh": {"fuzz"},
            ".golangci.yml": {"root_lint", "integration"},
            ".changes/unreleased/feature.yaml": set(),
        }
        for path, checks in cases.items():
            with self.subTest(path=path):
                self.assertEqual(checks_for(path), checks)

    def test_root_changes_cover_consumers_and_nested_modules(self):
        self.assertEqual(checks_for("authent.go"), GO_CHECKS)
        self.assertEqual(checks_for("authent_test.go"), {"root_tests", "root_lint", "fuzz"})
        self.assertEqual(checks_for("internal/saml/testdata/response.xml"), {"root_tests", "root_lint", "fuzz"})
        self.assertEqual(checks_for("go.mod"), GO_CHECKS | {"dependency", "workflows"})

    def test_nested_modules_have_independent_scope(self):
        self.assertEqual(checks_for("pgx/pgx.go"), {"integration", "consumer"})
        self.assertEqual(checks_for("redis/go.sum"), {"integration", "consumer", "dependency"})
        self.assertEqual(checks_for("integration/go.mod"), {"integration", "dependency"})

    def test_full_runs_and_changes_to_ci_check_everything(self):
        self.assertEqual(selected_checks(""), ALL_CHECKS)
        self.assertEqual(selected_checks("0" * 40), ALL_CHECKS)
        self.assertEqual(checks_for(".github/workflows/ci.yml"), ALL_CHECKS)
