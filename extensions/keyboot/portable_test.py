"""Offline cross-account, menu and storage fixtures. No real credentials."""

import base64
import hashlib
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent
kb = runpy.run_path(str(HERE / "keyboot.py"))
claim = runpy.run_path(str(HERE / "claim.py"))
volume = "12345678-1111-2222-3333-444444444444"
args = f"root=/dev/mapper/storage cryptdevice=UUID={volume}:storage splash".encode()


def credential(number, slot):
    return {
        "type": "systemd-fido2",
        "keyslots": [str(slot)],
        "fido2-clientPin-required": True,
        "fido2-up-required": True,
        "fido2-uv-required": False,
        "fido2-credential": base64.b64encode(bytes([number]) * 32).decode(),
    }


def fingerprint(number):
    return hashlib.sha256(bytes([number]) * 32).hexdigest()


class Portable(unittest.TestCase):
    def setUp(self):
        self.data = {
            "tokens": {"5": credential(1, 9), "11": credential(2, 7)},
            "keyslots": {"7": {}, "9": {}, "4": {}},
        }
        self.cfg = {
            "recovery_slot": 4,
            "accounts": {fingerprint(1): "alice", fingerprint(2): "bob"},
        }
        self.users = ["alice", "bob"]

    def routes(self):
        return kb["policy"](self.data, self.cfg, self.users)

    def test_multi(self):
        routes, recovery = self.routes()
        self.assertEqual(sorted(r[:3] for r in routes), [(5, 9, "alice"), (11, 7, "bob")])
        self.assertEqual(recovery, 4)
        header = kb["header"]((None, volume, routes, recovery, self.data, "storage"), args)
        self.assertIn("#define RECOVERY 4", header)
        self.assertIn('#define MAPPER "storage"', header)
        self.assertIn("#define OPTIONS 0", header)
        with tempfile.TemporaryDirectory() as work:
            f = Path(work) / "fixture.c"
            f.write_text(header + "int main(void){return sizeof routes / sizeof *routes != 2;}")
            exe = Path(work) / "fixture"
            subprocess.run(["cc", f, "-o", exe], check=True)
            subprocess.run([exe], check=True)
            if __import__("sys").platform == "linux":
                (Path(work) / "binding.h").write_text(header)
                subprocess.run(
                    [
                        "cc",
                        "-I",
                        work,
                        HERE / "bridge.c",
                        "-o",
                        exe,
                        "-lcryptsetup",
                        "-lfido2",
                        "-lcrypto",
                        "-ljson-c",
                    ],
                    check=True,
                )

    def test_switch(self):
        b = {"routes": self.routes()[0], "accounts": dict(alice=1100, bob=1101)}
        env = dict(PAM_USER="bob", PAM_TYPE="auth", PAM_SERVICE="omarchy-login")
        for token in ["5", "0", "99"]:
            with self.assertRaises(ValueError):
                claim["validate"]("fido-v1 boot bob 100 " + token, b, "boot", env, 101)
        self.assertEqual(claim["validate"]("fido-v1 boot bob 100 11", b, "boot", env, 101), 100)

    def test_policy_failure(self):
        for change in [
            dict(accounts={}),
            dict(accounts={fingerprint(1): "mallory"}),
            dict(accounts={fingerprint(4): "alice"}),
            dict(recovery_slot=7),
            dict(recovery_slot=2),
            dict(recovery_slot=True),
        ]:
            with self.assertRaises(ValueError):
                kb["policy"](self.data, self.cfg | change, self.users)
        self.data["tokens"]["5"]["fido2-clientPin-required"] = False
        with self.assertRaises(ValueError):
            self.routes()

    def test_ambiguity(self):
        for item in [credential(1, 7), credential(2, 9)]:
            self.data["tokens"]["11"] = item
            with self.assertRaises(ValueError):
                self.routes()

    def test_options(self):
        self.assertEqual(
            kb["options"](
                args.replace(b"storage splash", b"storage:allow-discards splash"), "storage", volume
            ),
            "CRYPT_ACTIVATE_ALLOW_DISCARDS",
        )
        for x in [
            args + b" root=other",
            args.replace(b"storage", b"other"),
            args.replace(b"1111", b"2222"),
        ]:
            with self.assertRaises(ValueError):
                kb["options"](x, "storage", volume)

    def test_boot_order(self):
        with tempfile.TemporaryDirectory() as d:
            boot = Path(d)
            uki = boot / "EFI/Linux/test-kernel.efi"
            uki.parent.mkdir(parents=True)
            uki.write_bytes(b"fixture")
            for n in (1, 3, 5):
                menu = f"timeout: 5\ndefault_entry: {n}\n" + "/Other\n" * (n - 1)
                menu += (
                    "/Linux\n protocol: efi\n path: boot():/EFI/Linux/test-kernel.efi#"
                    + kb["blake"](uki)
                    + "\n cmdline: quiet splash\n"
                )
                self.assertEqual(kb["discover"](menu, boot), uki)
                with patch.dict(kb["stock"].__globals__, UKI=uki):
                    raw, entry = kb["render_slot"](menu.encode(), "b", "a" * 128)
                    self.assertEqual(kb["discover"](raw.decode(), boot), uki)
                    state = {"slots": {"b": {"entry": entry.decode()}}}
                    self.assertEqual(kb["strip_slot"](raw, state), (menu.encode(), "b"))
                with self.assertRaises(ValueError):
                    kb["discover"](menu.replace("test-kernel", "../other"), boot)


class Partition(unittest.TestCase):
    dev = Path("/dev/mockroot2")
    guid = "bbbbbbbb-1111-2222-3333-444444444444"

    def parse(self, selector, link=True, extra="", mapper="root"):
        args = f"cryptdevice={selector}:{mapper}:allow-discards,no-read-workqueue root=/dev/mapper/root rd.luks.name={volume}=root {extra}".encode()
        with patch.dict(kb["options"].__globals__, read=lambda *a: self.guid), patch.object(
            Path, "is_block_device", return_value=True
        ), patch("os.path.samefile", return_value=link):
            return kb["options"](args, "root", volume, self.dev)

    def test_valid(self):
        for v in [
            "PARTUUID=" + self.guid,
            "/dev/disk/by-partuuid/" + self.guid,
            "UUID=" + volume,
            "/dev/disk/by-uuid/" + volume,
            str(self.dev),
        ]:
            self.assertEqual(
                self.parse(v), "CRYPT_ACTIVATE_ALLOW_DISCARDS|CRYPT_ACTIVATE_NO_READ_WORKQUEUE"
            )

    def test_invalid(self):
        for v in [
            "PARTUUID=" + volume,
            "UUID=" + self.guid,
            "PARTUUID=",
            "/dev/mockroot1",
            "PARTUUID=../mockroot2",
            "PARTUUID=" + self.guid + "/PARTNROFF=1",
        ]:
            with self.assertRaises(ValueError):
                self.parse(v)
        for kwargs in [
            dict(link=False),
            dict(extra="root=other"),
            dict(extra="cryptdevice=other:root"),
            dict(mapper="other"),
        ]:
            with self.assertRaises(ValueError):
                self.parse("PARTUUID=" + self.guid, **kwargs)


if __name__ == "__main__":
    unittest.main()
