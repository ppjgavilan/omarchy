"""Nonprivileged fixtures. No actual EFI, PAM or package configuration access."""

import tempfile, runpy, hashlib
from pathlib import Path


def run():
    k = runpy.run_path(str(Path(__file__).with_name("keyboot.py")))

    def deny(f):
        try:
            f()
        except ValueError:
            return
        raise AssertionError("Expected refusal")

    with tempfile.TemporaryDirectory() as name:
        d = Path(name)
        for v in ["old", "new"]:
            (d / v).mkdir()
            (d / v / "pkgbase").write_text("example-kernel")
            (d / v / "vmlinuz").write_bytes(v.encode())
        desired = hashlib.sha256(b"new").digest()
        if k["select_kernel"](desired, d) != "new":
            raise AssertionError
        deny(lambda: k["select_kernel"](hashlib.sha256(b"missing").digest(), d))
        (d / "old/vmlinuz").write_bytes(b"new")
        deny(lambda: k["select_kernel"](desired, d))
        print("PASS installed kernel selected, absent and ambiguous kernels rejected")
        state = dict(
            accounts={"alice": 1100}, routes=[], recovery=4, mapper="vault", metadata="A", uuid="x"
        )
        k["compatible"](state, state)
        for field in state:
            deny(lambda: k["compatible"](state, state | {field: "changed"}))
        print("PASS changed account, UID, volume and metadata rejected")
        stock = d / "custom.efi"
        stock.write_bytes(b"original")
        menu = d / "stock.conf"
        g = k["deploy"].__globals__
        g.update(UKI=stock, MENU=menu)
        original = (
            "timeout: 1\nquiet: yes\ndefault_entry: 2\n/Omarchy\n//main\n protocol: efi\n path: boot():/EFI/Linux/custom.efi#"
            + k["blake"](stock)
            + "\n cmdline: quiet splash\n///snapshots\n"
        )
        menu.write_text(original)
        image = d / "keyboot-test.efi"
        image.write_bytes(b"candidate" * 1500)
        g["print"] = lambda *args, **kwargs: None
        g.update(
            BOOT=d,
            ROOT=d / "installation",
            STATE=d / "installation/state.json",
            DB=d / "db.lck",
            LOCK=d / "boot.lock",
            PAC=d / "zzz-keyboot-refresh.hook",
            UNIT=d / "unit",
            guard=lambda: None,
            trusted=lambda p: p,
        )
        (d / "EFI").mkdir()
        for change in (
            original.replace("entry: 2", "entry: 1"),
            original.replace(k["blake"](stock), "0" * 128),
            original + "\n/path\n path: boot():/EFI/kb88.efi\n",
        ):
            deny(lambda: k["stock"](change))
        import json

        st = k["create"]({"binding": json.dumps(state)})
        if k["adjust"]({"claim.py": (Path(__file__).parent / "claim.py").read_text()}, "b")[
            "claim.py"
        ].encode() != k["claim_for"]("b"):
            raise AssertionError
        baseline = original.encode()
        k["deploy"](st, "a", image, baseline, baseline, "first", d)
        a = menu.read_bytes()
        if k["strip_slot"](a, st) != (baseline, "a"):
            raise AssertionError
        k["verify_slot"](st, "a")
        deny(lambda: k["strip_slot"](a.replace(b"/KeyBoot", b"/Edited"), st))
        menu.write_bytes(a + b"# Snapper notification\n")
        deny(lambda: k["deploy"](st, "b", image, a, baseline, "second", d))
        if k["slotfile"]("b").exists():
            raise AssertionError
        print("PASS concurrent menu edit detected before slot B publication")
        original2 = menu.read_bytes()
        base2 = k["strip_slot"](original2, st)[0]
        image.write_bytes(b"new kernel")
        k["deploy"](st, "b", image, original2, base2, "second", d)
        k["verify_slot"](st, "a")
        k["verify_slot"](st, "b")
        b = menu.read_bytes()
        if k["strip_slot"](b, st) != (base2, "b"):
            raise AssertionError
        saved = k["slotfile"]("a").read_bytes()
        k["slotfile"]("a").write_bytes(b"bad")
        deny(lambda: k["uninstall"](st))
        if menu.read_bytes() != b:
            raise AssertionError
        k["slotfile"]("a").write_bytes(saved)

        def mock_read(*args):
            if args[0] == "pacman-conf":
                return str(d / "hooks")
            if args[1] == "daemon-reload":
                return ""
            if args[1] == "show":
                return str(g["UNIT"])
            raise AssertionError(args)

        g["read"] = mock_read
        (d / "hooks").mkdir()
        for name in ["90-mkinitcpio-install", "99-omarchy-limine", "zz-sbctl"]:
            (d / "hooks" / (name + ".hook")).touch()
        k["manage_hooks"](True)
        if g["PAC"].read_bytes() != k["HOOK_DATA"] or g["UNIT"].read_bytes() != k["UNIT_DATA"]:
            raise AssertionError
        g["PAC"].write_bytes(b"external")
        deny(lambda: k["manage_hooks"](False))
        g["PAC"].write_bytes(k["HOOK_DATA"])
        k["uninstall"](st)
        if g["UNIT"].exists() or g["PAC"].exists():
            raise AssertionError
        print("PASS simulated hook activation, external edit refusal and hook removal")
        if menu.read_bytes() != base2 or g["ROOT"].exists():
            raise AssertionError
        print(
            "PASS fixture-only A/B switch, corruption refusal and preservation of later menu changes"
        )


if __name__ == "__main__":
    run()
