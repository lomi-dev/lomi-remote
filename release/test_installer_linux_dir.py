"""Audit H2-4: a refused Linux install directory is named and not left behind."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

TEMPLATE = Path(__file__).resolve().parent / "install.sh.in"
PIN = "a" * 64


class RefusedInstallDirectoryTests(unittest.TestCase):
    def test_refusal_names_the_path_and_removes_the_new_directory(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            bundle = root / "bundle"
            bundle.mkdir()
            text = TEMPLATE.read_text(encoding="utf-8")
            for placeholder, value in {
                "@@RELEASE_ORIGIN_SHELL@@": "'https://example.test/'",
                "@@VERSION_SHELL@@": "'1.2.3'",
                "@@TARGET_NAME_SHELL@@": "'linux/x86_64/lomiremote'",
                "@@PLATFORM_SHELL@@": "'linux-x86_64'",
                "@@ROOT_SHA256_SHELL@@": f"'{PIN}'",
                "@@TEAM_ID_SHELL@@": "''",
            }.items():
                text = text.replace(placeholder, value)
            (bundle / "install.sh").write_text(text, encoding="utf-8")
            updater = bundle / "lomi-update-trust"
            updater.write_text(
                "#!/bin/sh\n"
                f"[ \"$1\" = root-pin ] && {{ echo {PIN}; exit 0; }}\n"
                "[ \"$1\" = validate-install-dir ] && { echo \"Error: unsafe component /loose\" >&2; exit 1; }\n"
                "exit 2\n",
                encoding="utf-8",
            )
            updater.chmod(0o700)
            target = root / "loose" / "lib"
            result = subprocess.run(
                ["/bin/sh", str(bundle / "install.sh"), "install"],
                env={**os.environ, "HOME": str(root), "LOMI_INSTALL_DIR": str(target),
                     "LOMI_PROFILE_DIR": str(root / "profile")},
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("/loose", result.stderr)
            self.assertIn(str(target), result.stderr)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
