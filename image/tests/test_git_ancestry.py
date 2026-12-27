"""Focused offline Git-ancestry receipt tests."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from image.atomic import git_ancestry


class GitAncestryReceiptTests(unittest.TestCase):
    def git(self, root, *arguments):
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(root), *arguments],
            check=True, capture_output=True, text=True,
            env={
                "HOME": str(root),
                "PATH": "/usr/bin:/bin",
                "GIT_AUTHOR_NAME": "Ancestry Test",
                "GIT_AUTHOR_EMAIL": "ancestry@example.invalid",
                "GIT_COMMITTER_NAME": "Ancestry Test",
                "GIT_COMMITTER_EMAIL": "ancestry@example.invalid",
            },
        )
        return result.stdout.strip()

    def repository(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name).resolve()
        self.git(root, "init", "--quiet")
        (root / "lineage.txt").write_text("predecessor\n")
        self.git(root, "add", "lineage.txt")
        self.git(root, "commit", "--quiet", "-m", "predecessor")
        predecessor = self.git(root, "rev-parse", "HEAD")
        (root / "lineage.txt").write_text("successor\n")
        self.git(root, "add", "lineage.txt")
        self.git(root, "commit", "--quiet", "-m", "successor")
        successor = self.git(root, "rev-parse", "HEAD")
        return temporary, root, predecessor, successor

    def test_linear_history_produces_and_revalidates_closed_receipt(self):
        temporary, root, predecessor, successor = self.repository()
        with temporary:
            raw = git_ancestry.render_receipt(
                root, "generic", predecessor, successor)
            receipt = git_ancestry.validate_receipt(
                raw, git_ancestry.REPOSITORY, "generic",
                predecessor, successor)
            self.assertEqual(receipt["git"]["merge_base"], predecessor)
            self.assertTrue(receipt["git"]["predecessor_is_ancestor"])
            self.assertFalse(receipt["git"]["shallow"])
            self.assertEqual(
                git_ancestry.verify_receipt(
                    root, raw, git_ancestry.REPOSITORY, "generic",
                    predecessor, successor),
                receipt)
            output = root / git_ancestry.receipt_path(123)
            output.parent.mkdir(parents=True)
            binding = git_ancestry.write_receipt(
                root, output, "generic", predecessor, successor, 123)
            self.assertEqual(binding["sha256"], hashlib.sha256(
                output.read_bytes()).hexdigest())
            self.assertEqual(
                git_ancestry.load_retained_receipt(root, binding), receipt)
            with self.assertRaisesRegex(ValueError, "must be fresh"):
                git_ancestry.write_receipt(
                    root, output, "generic", predecessor, successor, 123)

    def test_producer_refuses_shallow_and_unrelated_histories(self):
        temporary, root, predecessor, successor = self.repository()
        with temporary:
            shallow = Path(self.git(root, "rev-parse", "--git-path", "shallow"))
            if not shallow.is_absolute():
                shallow = root / shallow
            shallow.write_text(predecessor + "\n")
            with self.assertRaisesRegex(ValueError, "shallow"):
                git_ancestry.render_receipt(
                    root, "generic", predecessor, successor)
            shallow.unlink()

            tree = self.git(root, "rev-parse", successor + "^{tree}")
            unrelated = self.git(root, "commit-tree", tree, "-m", "unrelated")
            with self.assertRaisesRegex(ValueError, "not an ancestor"):
                git_ancestry.render_receipt(
                    root, "generic", predecessor, unrelated)

            common = Path(self.git(root, "rev-parse", "--git-common-dir"))
            if not common.is_absolute():
                common = root / common
            grafts = common.resolve() / "info/grafts"
            grafts.parent.mkdir(parents=True, exist_ok=True)
            grafts.write_text(unrelated + " " + predecessor + "\n")
            self.assertEqual(
                self.git(root, "merge-base", predecessor, unrelated),
                predecessor,
            )
            with self.assertRaisesRegex(ValueError, "grafts"):
                git_ancestry.render_receipt(
                    root, "generic", predecessor, unrelated)

    def test_retained_loader_refuses_missing_tampered_and_substituted_receipts(self):
        temporary, root, predecessor, successor = self.repository()
        with temporary:
            raw = git_ancestry.render_receipt(
                root, "generic", predecessor, successor)
            run_id = 123
            relative = git_ancestry.receipt_path(run_id)
            binding = git_ancestry.receipt_binding(
                relative, raw, "generic", predecessor, successor)
            with self.assertRaisesRegex(ValueError, "unavailable"):
                git_ancestry.load_retained_receipt(root, binding)

            path = root / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(raw + b" ")
            with self.assertRaisesRegex(ValueError, "bytes changed"):
                git_ancestry.load_retained_receipt(root, binding)

            path.write_bytes(raw)
            changed = json.loads(raw)
            changed["variant"] = "nvidia"
            substituted = (json.dumps(changed, indent=2) + "\n").encode()
            substituted_binding = copy.deepcopy(binding)
            substituted_binding["bytes"] = len(substituted)
            substituted_binding["sha256"] = hashlib.sha256(
                substituted).hexdigest()
            path.write_bytes(substituted)
            with self.assertRaisesRegex(ValueError, "differs"):
                git_ancestry.load_retained_receipt(root, substituted_binding)

    def test_binding_rejects_cross_variant_and_current_successor_mismatch(self):
        temporary, root, predecessor, successor = self.repository()
        with temporary:
            raw = git_ancestry.render_receipt(
                root, "generic", predecessor, successor)
            binding = git_ancestry.receipt_binding(
                git_ancestry.receipt_path(123), raw,
                "generic", predecessor, successor)
            git_ancestry.validate_binding(
                binding, "generic", predecessor, successor, 123)
            with self.assertRaisesRegex(ValueError, "binding differs"):
                git_ancestry.validate_binding(
                    binding, "nvidia", predecessor, successor, 123)
            with self.assertRaisesRegex(ValueError, "binding differs"):
                git_ancestry.validate_binding(
                    binding, "generic", predecessor, "f" * 40, 123)


if __name__ == "__main__":
    unittest.main()
