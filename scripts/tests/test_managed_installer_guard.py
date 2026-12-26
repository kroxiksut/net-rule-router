"""Source-level checks for the managed-policy installer refusal and package gate."""

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class ManagedInstallerGuardTests(unittest.TestCase):
    def test_msi_package_gate_checks_the_compiled_launch_condition(self):
        source = (ROOT / "scripts/check-windows-package.ps1").read_text(encoding="utf-8-sig")
        languages = source.split("function Test-MsiLanguages", 1)[1].split("$symbolArchives =", 1)[0]
        self.assertIn("FROM ``LaunchCondition``", languages)
        self.assertIn("if ($managedLaunch -notcontains 'NOT MANAGED_OWNER')", languages)
        self.assertIn("$failures.Add(", languages.split("if ($managedLaunch -notcontains 'NOT MANAGED_OWNER')", 1)[1])

    def test_inno_refusal_explains_the_unavailable_capability_in_both_languages(self):
        source = (ROOT / "packaging/windows/NetRuleRouter.iss").read_text(encoding="utf-8-sig")
        english = next(line for line in source.splitlines() if line.startswith("english.ManagedPolicyRefused="))
        russian = next(line for line in source.splitlines() if line.startswith("russian.ManagedPolicyRefused="))
        self.assertIn("cannot safely activate managed policy", english)
        self.assertIn("не может безопасно включить управляемую политику", russian)


if __name__ == "__main__":
    unittest.main()
