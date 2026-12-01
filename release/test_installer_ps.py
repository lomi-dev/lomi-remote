"""Audit W1-3/W1-5: privileged PowerShell modes check the bundle and avoid user %TEMP%."""
from pathlib import Path
import unittest

TEMPLATE = (Path(__file__).resolve().parent / "install.ps1.in").read_text(encoding="utf-8")


class PrivilegedModeTests(unittest.TestCase):
    def test_bundle_check_runs_before_the_script_signature_check(self):
        guard = TEMPLATE.index("if ($BrokerMode -or $HostServiceMode) { Assert-AdminOnlyBundle")
        signature = TEMPLATE.index("if (-not (Test-AuthenticodeFile $MyInvocation.MyCommand.Path))")
        self.assertLess(guard, signature)

    def test_add_type_is_confined_to_the_private_temp_helper(self):
        self.assertEqual(TEMPLATE.count("Add-Type -TypeDefinition"), 1)
        self.assertEqual(TEMPLATE.count("Add-BrokerBootstrapType\n"), 2)


if __name__ == "__main__":
    unittest.main()
