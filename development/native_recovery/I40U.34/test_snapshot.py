import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import qualify_snapshot as q


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "snapshot"
        self.pin = "1" * 40
        self.tree = "2" * 40
        self.data = b"int main(void){return 0;}\n"
        self.sha = q.blob_id(self.data)
        self.specs = {"fixture": ("test/repo", self.pin, ("src/main.c",))}
        self.base = "repos/test/repo/git/"
        self.responses = {
            self.base + "commits/" + self.pin: {"sha": self.pin, "tree": {"sha": self.tree}},
            self.base + "trees/" + self.tree + "?recursive=1": {"sha": self.tree, "truncated": False, "tree": [{"path": "src/main.c", "sha": self.sha, "size": len(self.data), "type": "blob", "mode": "100644"}]},
            self.base + "blobs/" + self.sha: {"sha": self.sha, "size": len(self.data), "encoding": "base64", "content": base64.b64encode(self.data).decode()},
        }

    def fetch(self):
        q.fetch_snapshot(self.root, self.specs, self.responses.__getitem__)

    def test_roundtrip(self):
        self.fetch()
        self.assertEqual(q.verify_snapshot(self.root, self.specs), 1)
        self.assertEqual((self.root / "fixture/src/main.c").read_bytes(), self.data)

    def test_tamper(self):
        self.fetch()
        (self.root / "fixture/src/main.c").write_bytes(b"x" * len(self.data))
        with self.assertRaisesRegex(ValueError, "blob mismatch"):
            q.verify_snapshot(self.root, self.specs)

    def test_extra_missing(self):
        self.fetch()
        extra = self.root / "fixture/src/other.h"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            q.verify_snapshot(self.root, self.specs)
        extra.unlink()
        (self.root / "fixture/src/main.c").unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            q.verify_snapshot(self.root, self.specs)

    def test_symlink(self):
        self.fetch()
        f = self.root / "fixture/src/main.c"
        f.unlink()
        other = Path(self.tmp.name) / "other"
        other.write_bytes(self.data)
        f.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "symlink"):
            q.verify_snapshot(self.root, self.specs)

    def test_wrong_pin(self):
        self.fetch()
        f = self.root / "manifest.json"
        manifest = json.loads(f.read_text())
        manifest["repositories"]["fixture"]["commit"] = "3" * 40
        f.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "pin"):
            q.verify_snapshot(self.root, self.specs)

    def test_truncated_tree(self):
        self.responses[self.base + "trees/" + self.tree + "?recursive=1"]["truncated"] = True
        with self.assertRaisesRegex(ValueError, "incomplete tree"):
            self.fetch()
        self.assertFalse(self.root.exists())
        self.assertEqual(list(self.root.parent.iterdir()), [])

    def test_bad_remote_blob(self):
        self.responses[self.base + "blobs/" + self.sha]["content"] = base64.b64encode(b"x" * len(self.data)).decode()
        with self.assertRaisesRegex(ValueError, "bytes mismatch"):
            self.fetch()
        self.assertFalse(self.root.exists())

    def test_existing_destination(self):
        self.root.mkdir()
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.fetch()
        self.assertTrue(self.root.is_dir())

    def test_no_compile_on_unverified_snapshot(self):
        with patch.object(q.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                q.qualify(self.root)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
