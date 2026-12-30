"""Offline tests only. No actual service manager calls."""

import unittest, tempfile, tomllib
from pathlib import Path
from unittest.mock import patch
import keylogin as k


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.root = base / "keylogin-portable"
        self.override = base / "service.d" / "90-test.conf"
        self.override.parent.mkdir()

        def fake(*args):
            if args == ("daemon-reload",):
                return ""
            return {
                "LoadState": "loaded",
                "ExecStart": "{ path=/usr/bin/greetd ; argv[]=" + k.EXEC + " ; }",
                "BindReadOnlyPaths": k.BIND + ":rbind",
            }[args[3]]

        ctx = patch.multiple(
            k,
            DEST=self.root,
            DROP=self.override,
            system=fake,
            trusted=lambda p: None,
            protected=lambda p: None,
        )
        ctx.start()
        self.addCleanup(ctx.stop)
        self.files = {"greeter": "#!/bin/bash\nexit 0\n", "config.toml": "[general]\n"}

    def test_policy(self):
        cfg = dict(admin=["alice", "carol"], user=["bob"], user_pin=False, timeout_seconds=45)
        for change in (
            dict(admin=[]),
            dict(admin=["root"]),
            dict(user=["alice"]),
            dict(user=["bad:name"]),
        ):
            with self.assertRaises(ValueError):
                k.policy(cfg | change)
        pam = k.render_pam(
            "auth include greetd\naccount include greetd\nsession include greetd\n", cfg
        )
        self.assertIn("user in alice:carol:bob", pam)
        self.assertIn("pinverification=1", pam)
        self.assertIn("pinverification=0", pam)

    def test_roundtrip(self):
        k.install(self.files)
        self.assertEqual(self.override.read_text(), k.OVERRIDE)
        self.assertEqual((self.root / "greeter").stat().st_mode & 0o777, 0o755)
        k.rollback()
        self.assertFalse(self.override.exists())
        self.assertTrue(self.root.is_dir())

    def test_collision(self):
        self.override.write_text("existing")
        with self.assertRaises(FileExistsError):
            k.install(self.files)
        self.assertEqual(self.override.read_text(), "existing")
        self.assertFalse(self.root.exists())
        with self.assertRaises(ValueError):
            k.rollback()

    def test_failed_reload_validation(self):
        with patch.object(k, "system", return_value="bad"):
            with self.assertRaises(ValueError):
                k.install(self.files)
        self.assertFalse(self.root.exists())
        self.assertFalse(self.override.exists())

    def test_unchanged(self):
        files = {f: (k.BASE / f).read_text() for f in k.EXPECTED}
        files["Roster.js"] = (
            "var settings = "
            + k.json.dumps(
                k.policy(dict(admin=["alice"], user=["bob"], user_pin=True, timeout_seconds=45))
            )
            + ";\n"
        )
        k.verify_bundle(files)
        files["LoginFlow.qml"] += " "
        with self.assertRaises(ValueError):
            k.verify_bundle(files)

    def test_paths(self):
        f = {
            "greeter": "/run/keylogin-build/greeter.lua",
            "greeter.lua": "/run/keylogin-build/shell.qml",
            "config.toml": '[general]\nservice="omarchy-login"\nrunfile="/run/keylogin-build/greetd.run"\n[default_session]\ncommand="/run/keylogin-build/greeter alice"\n',
        }
        f["Roster.js"] = (
            "var settings = "
            + k.json.dumps(dict(admin=["alice"], user=["bob"], user_pin=True, timeout_seconds=45))
            + ";\n"
        )
        out = k.relocate(f)
        self.assertNotIn("/run/keylogin-build/", str(out))
        self.assertIn("/run/keylogin-portable-greetd.run", out["config.toml"])


if __name__ == "__main__":
    unittest.main()
