"""Check the lightweight source-install command."""

import os
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "packaging" / "install-source.sh"


class SourceInstallTests(unittest.TestCase):
    def run_function(self, expression):
        return subprocess.run(
            [
                "bash",
                "-c",
                f"source {INSTALLER!s}; {expression}",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_installer_is_executable_and_has_valid_syntax(self):
        self.assertTrue(os.access(INSTALLER, os.X_OK))
        result = subprocess.run(
            ["bash", "-n", INSTALLER],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_go_version_boundaries(self):
        for version in ("1.26.12", "1.27.0", "2.0.0"):
            with self.subTest(version=version):
                result = self.run_function(
                    f'version_at_least {version} "$minimum_go"'
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        for version in ("1.25.10", "1.26.11"):
            with self.subTest(version=version):
                result = self.run_function(
                    f'version_at_least {version} "$minimum_go"'
                )
                self.assertNotEqual(result.returncode, 0)

    def test_node_version_ranges_match_locked_dependencies(self):
        for version in ("20.19.0", "22.12.0", "24.0.0", "26.1.0"):
            with self.subTest(version=version):
                result = self.run_function(f"node_version_supported {version}")
                self.assertEqual(result.returncode, 0, result.stderr)
        for version in ("20.18.9", "21.9.0", "22.11.0", "23.9.0"):
            with self.subTest(version=version):
                result = self.run_function(f"node_version_supported {version}")
                self.assertNotEqual(result.returncode, 0)

    def test_app_rust_version_boundaries(self):
        for version in ("1.90.0", "1.90.1", "1.91.0", "2.0.0"):
            with self.subTest(version=version):
                result = self.run_function(
                    f"version_at_least {version} 1.90.0"
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        for version in ("1.89.0", "1.89.9"):
            with self.subTest(version=version):
                result = self.run_function(
                    f"version_at_least {version} 1.90.0"
                )
                self.assertNotEqual(result.returncode, 0)

    def test_non_amd64_warning_describes_runtime_limits(self):
        for architecture in ("aarch64", "arm64", "riscv64"):
            with self.subTest(architecture=architecture):
                result = self.run_function(
                    f"print_architecture_warning {architecture}"
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("limited support", result.stderr)
                self.assertIn("isolation", result.stderr)
                self.assertIn("sandboxing", result.stderr)

        amd64 = self.run_function("print_architecture_warning x86_64")
        self.assertEqual(amd64.returncode, 0, amd64.stderr)
        self.assertEqual(amd64.stderr, "")

    def test_install_part_selection(self):
        for expression, expected in (
            ("select_parts daemon", "1 0"),
            ("select_parts app", "0 1"),
            ("select_parts daemon app", "1 1"),
        ):
            with self.subTest(expression=expression):
                result = self.run_function(
                    f"{expression}; printf '%s %s' \"$install_daemon\" \"$install_app\""
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

        for expression in ("select_parts", "select_parts unknown"):
            with self.subTest(expression=expression):
                result = self.run_function(expression)
                self.assertEqual(result.returncode, 2)

    def test_just_install_passes_parts_to_lightweight_installer(self):
        result = subprocess.run(
            ["just", "--dry-run", "install", "daemon", "app"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        output = result.stdout + result.stderr
        self.assertIn("./packaging/install-source.sh", output)
        self.assertIn("daemon app", output)
        for excluded in ("nix", "docker", "goreleaser"):
            self.assertNotIn(excluded, output.lower())


if __name__ == "__main__":
    unittest.main()
