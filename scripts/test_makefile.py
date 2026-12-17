"""Tests for the repository Makefile (run: python -m unittest discover -s scripts -p 'test_*.py').
`make -n` prints what a target would run without running it, so no podman or VM is needed."""
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def make_n(*args):
    return subprocess.run(["make", "-n", "-C", str(REPO), *args], capture_output=True, text=True)


class MakefileTest(unittest.TestCase):
    def test_darwin_goes_through_lima(self):
        res = make_n("acceptance-podman", "UNAME_S=Darwin")
        self.assertEqual(res.returncode, 0, res.stderr)
        # drop make's own "Entering/Leaving directory" lines and strip the trailing
        # space GNU make 3.81 leaves when $(KEEP_FLAG) is empty
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("make:")]
        self.assertEqual(lines, ["deploy/lima/lima.sh up", "deploy/lima/lima.sh e2e acceptance"])

    def test_darwin_keep_is_forwarded(self):
        res = make_n("acceptance-podman", "UNAME_S=Darwin", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("deploy/lima/lima.sh e2e acceptance --keep", res.stdout)

    def test_linux_runs_the_script_natively_behind_a_podman_guard(self):
        res = make_n("acceptance-podman", "UNAME_S=Linux", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("command -v podman", res.stdout)
        self.assertIn("scripts/e2e-acceptance.sh --keep", res.stdout)
        self.assertNotIn("lima.sh", res.stdout)

    def test_unsupported_host_message(self):
        res = make_n("acceptance-podman", "UNAME_S=FreeBSD")
        self.assertEqual(res.returncode, 0, res.stderr)  # -n prints the recipe; the recipe itself exits 1
        self.assertIn("unsupported host FreeBSD", res.stdout)
        self.assertIn("exit 1", res.stdout)
        self.assertNotIn("deploy/lima", res.stdout)
        # the message names the script; the recipe must not RUN it
        self.assertFalse(any(l.strip().startswith("scripts/e2e-acceptance.sh") for l in res.stdout.splitlines()), res.stdout)

    def test_embeddings_darwin_goes_through_lima(self):
        res = make_n("acceptance-embeddings", "UNAME_S=Darwin")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("make:")]
        self.assertEqual(lines, ["deploy/lima/lima.sh up", "deploy/lima/lima.sh e2e embeddings"])

    def test_embeddings_darwin_keep_is_forwarded(self):
        res = make_n("acceptance-embeddings", "UNAME_S=Darwin", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("deploy/lima/lima.sh e2e embeddings --keep", res.stdout)

    def test_embeddings_linux_runs_the_script_natively_behind_a_podman_guard(self):
        res = make_n("acceptance-embeddings", "UNAME_S=Linux", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("command -v podman", res.stdout)
        self.assertIn("scripts/e2e-embeddings.sh --keep", res.stdout)
        self.assertNotIn("lima.sh", res.stdout)

    def test_embeddings_unsupported_host_message(self):
        res = make_n("acceptance-embeddings", "UNAME_S=FreeBSD")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unsupported host FreeBSD", res.stdout)
        self.assertIn("exit 1", res.stdout)
        self.assertNotIn("deploy/lima", res.stdout)
        self.assertFalse(any(l.strip().startswith("scripts/e2e-embeddings.sh") for l in res.stdout.splitlines()), res.stdout)

    def test_memory_darwin_runs_lima_then_the_native_seatbelt_leg(self):
        res = make_n("acceptance-memory", "UNAME_S=Darwin")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("make:")]
        self.assertEqual(lines[1:], ["deploy/lima/lima.sh up", "deploy/lima/lima.sh e2e memory", "scripts/e2e-memory-seatbelt.sh"])
        self.assertIn("sandbox-exec", lines[0])

    def test_memory_darwin_keep_is_forwarded_to_the_podman_leg_only(self):
        res = make_n("acceptance-memory", "UNAME_S=Darwin", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("deploy/lima/lima.sh e2e memory --keep", res.stdout)
        self.assertNotIn("e2e-memory-seatbelt.sh --keep", res.stdout)

    def test_memory_linux_runs_the_podman_script_only_behind_a_podman_guard(self):
        res = make_n("acceptance-memory", "UNAME_S=Linux", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("command -v podman", res.stdout)
        self.assertIn("scripts/e2e-memory.sh --keep", res.stdout)
        self.assertNotIn("lima.sh", res.stdout)
        self.assertNotIn("seatbelt", res.stdout)

    def test_memory_unsupported_host_message(self):
        res = make_n("acceptance-memory", "UNAME_S=FreeBSD")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unsupported host FreeBSD", res.stdout)
        self.assertIn("exit 1", res.stdout)
        self.assertNotIn("deploy/lima", res.stdout)
        self.assertFalse(any(l.strip().startswith("scripts/e2e-memory.sh") for l in res.stdout.splitlines()), res.stdout)

    def test_drive_darwin_runs_lima_then_the_native_seatbelt_leg_requiring_network(self):
        res = make_n("acceptance-drive", "UNAME_S=Darwin")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("make:")]
        self.assertEqual(lines[1:], ["deploy/lima/lima.sh up", "deploy/lima/lima.sh e2e drive", "DRIVE_SEATBELT_REQUIRE_NET=1 scripts/e2e-drive-seatbelt.sh"])
        self.assertIn("sandbox-exec", lines[0])

    def test_drive_darwin_keep_is_forwarded_to_the_podman_leg_only(self):
        res = make_n("acceptance-drive", "UNAME_S=Darwin", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("deploy/lima/lima.sh e2e drive --keep", res.stdout)
        self.assertNotIn("e2e-drive-seatbelt.sh --keep", res.stdout)

    def test_drive_linux_runs_the_podman_script_only_behind_a_podman_guard(self):
        res = make_n("acceptance-drive", "UNAME_S=Linux", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("command -v podman", res.stdout)
        self.assertIn("scripts/e2e-drive.sh --keep", res.stdout)
        self.assertNotIn("lima.sh", res.stdout)
        self.assertNotIn("seatbelt", res.stdout)

    def test_drive_unsupported_host_message(self):
        res = make_n("acceptance-drive", "UNAME_S=FreeBSD")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unsupported host FreeBSD", res.stdout)
        self.assertIn("exit 1", res.stdout)
        self.assertNotIn("deploy/lima", res.stdout)
        self.assertFalse(any(l.strip().startswith("scripts/e2e-drive.sh") for l in res.stdout.splitlines()), res.stdout)

    def test_rag_podman_darwin_boots_lima_then_runs_rag(self):
        res = make_n("acceptance-rag-podman", "UNAME_S=Darwin")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith("make:")]
        self.assertEqual(lines, ["deploy/lima/lima.sh up", "deploy/lima/lima.sh e2e rag"])

    def test_rag_podman_linux_runs_the_script_natively_behind_a_podman_guard(self):
        res = make_n("acceptance-rag-podman", "UNAME_S=Linux", "HUB_DIR=/x", "KEEP=1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("command -v podman", res.stdout)
        self.assertIn("HUB_DIR=/x KEEP=1 scripts/e2e-rag-podman.sh", res.stdout)
        self.assertNotIn("lima.sh", res.stdout)

    def test_rag_podman_unsupported_host_message(self):
        res = make_n("acceptance-rag-podman", "UNAME_S=FreeBSD")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("unsupported host FreeBSD", res.stdout)
        self.assertIn("exit 1", res.stdout)
        self.assertFalse(any(l.strip().startswith("scripts/e2e-rag-podman.sh") for l in res.stdout.splitlines()), res.stdout)

    def test_every_script_a_recipe_runs_directly_is_executable(self):
        import os
        import re
        text = (REPO / "Makefile").read_text()
        for rel in sorted(set(re.findall(r"^\t(?:@)?(?:\w+=\S+ )*(scripts/[\w./-]+\.sh)\b", text, re.M))):
            self.assertTrue(os.access(REPO / rel, os.X_OK), rel + " is run directly by a Makefile recipe but is not executable")

    def test_help_is_the_default_goal(self):
        res = make_n()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("acceptance-podman", res.stdout)
        self.assertIn("acceptance-embeddings", res.stdout)
        self.assertIn("acceptance-memory", res.stdout)
        self.assertIn("acceptance-drive", res.stdout)
        self.assertIn("KEEP=1", res.stdout)


if __name__ == "__main__":
    unittest.main()
