"""Audit H2-1: jobs that use signing secrets or the release runner need an environment."""
from pathlib import Path
import re
import unittest

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def jobs(text):
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"\n  ([a-z][a-z0-9_-]*):\n", "\n" + body)
    return dict(zip(parts[1::2], parts[2::2]))


class WorkflowEnvironmentTest(unittest.TestCase):
    def check(self, name, environment):
        for job, text in jobs((WORKFLOWS / name).read_text()).items():
            sensitive = "secrets.LOMI_" in text or "self-hosted" in text
            if sensitive:
                self.assertRegex(text, rf"\n    environment: {environment}\n", f"{name}:{job}")

    def test_release_jobs(self):
        self.check("release.yml", "lomi-release")

    def test_refresh_job(self):
        self.check("refresh-release-metadata.yml", "lomi-metadata")


if __name__ == "__main__":
    unittest.main()
