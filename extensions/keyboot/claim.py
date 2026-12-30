"""Root-only, one-shot PAM decision for the dedicated greetd mount namespace."""

import os, sys, time, json, stat, hashlib, subprocess, pwd
from pathlib import Path

BASE = Path("/run/keyboot-portable")


def check(ok):
    if not ok:
        raise ValueError()


def regular(path, private=False):
    s = path.lstat()
    check(
        stat.S_ISREG(s.st_mode)
        and s.st_uid == 0
        and s.st_nlink == 1
        and not s.st_mode & (0o077 if private else 0o022)
    )
    return path


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def clock():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000


def read(*cmd):
    return subprocess.check_output(
        cmd,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
        timeout=4,
        text=True,
    ).strip()


def validate(raw, b, boot, env, now):
    route, key, user, stamp, token = raw.split()
    check([r[2] for r in b["routes"] if str(r[0]) == token] == [user])
    check([route, key] == ["fido-v1", boot])
    check(
        env.get("PAM_TYPE") == "auth"
        and env.get("PAM_SERVICE") == "omarchy-login"
        and env.get("PAM_USER") == user
        and not env.get("PAM_RHOST")
    )
    check(
        user in b["accounts"]
        and stamp.isdecimal()
        and 0 < int(stamp) <= now < int(stamp) + 30000000
    )
    return int(stamp)


def verify(b):
    user = b["selected"]
    check(pwd.getpwnam(user).pw_uid == b["accounts"][user])
    for p, h in b["files"].items():
        check(digest(regular(Path(p))) == h)
    check(digest(Path("/etc/pam.d/omarchy-login")) == b["pam"])
    receipt = regular(Path("/var/lib/keyboot-portablea.sha256"), True).read_text().strip()
    check(digest(Path("/boot/EFI/kb30a.efi")) == receipt)
    check("/EFI/kb30a.efi#" in Path("/boot/limine.conf").read_text())
    dm = (Path("/dev/mapper") / b["mapper"]).resolve(strict=True)
    check(dm.is_block_device() and dm.name.startswith("dm-"))
    sysdev = Path("/sys/class/block") / dm.name
    check(
        (sysdev / "dm/uuid").read_text().strip().lower()
        == "crypt-luks2-" + b["uuid"].replace("-", "") + "-" + b["mapper"].lower()
    )
    slaves = list((sysdev / "slaves").iterdir())
    check(len(slaves) == 1)
    dev = Path("/dev") / slaves[0].name
    check(dev.is_block_device() and read("/usr/bin/cryptsetup", "luksUUID", str(dev)) == b["uuid"])
    check(
        os.stat("/").st_dev == dm.stat().st_rdev
        or Path(
            read("/usr/bin/findmnt", "-n", "-o", "SOURCE", "--target", "/").split("[")[0]
        ).resolve()
        == dm
    )
    data = json.loads(read("/usr/bin/cryptsetup", "luksDump", "--dump-json-metadata", str(dev)))
    check(hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest() == b["metadata"])


def claim():
    check(os.getuid() == os.geteuid() == 0)
    s = BASE.lstat()
    check(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)
    # Only one process can remove this name. Never recreate it, even on failure.
    used = BASE / "consumed"
    os.rename(BASE / "pending", used)
    raw = regular(used, True).read_text()
    used.unlink()
    b = json.loads(regular(BASE / "binding", True).read_text())
    stamp = validate(
        raw, b, Path("/proc/sys/kernel/random/boot_id").read_text().strip(), os.environ, clock()
    )
    b["selected"] = os.environ["PAM_USER"]
    verify(b)
    elapsed = clock() - stamp
    check(0 <= elapsed < 30000000)
    with (BASE / "accepted").open("x") as out:
        out.write(str(elapsed) + "\n")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        claim()
    except Exception:
        sys.exit(1)
