"""KeyBoot portable preview. Managed Omarchy image builder."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

UKI = None
MENU = Path("/boot/limine.conf")
ANSWER = Path("/usr/share/omarchy/default/splash/answer")
PLUGIN = "/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so"
FIDO = "/usr/lib/libfido2.so.1"
CONFIG = r"""
source /etc/mkinitcpio.conf || exit 1
for kb_file in /etc/mkinitcpio.conf.d/*.conf; do
    [[ -f "$kb_file" ]] || continue
    source "$kb_file" || exit 1
done
unset kb_file
case " ${HOOKS[*]} " in
    *" omarchy-splash "*"block encrypt filesystems "*) ;;
    *) echo "Unexpected Omarchy hooks" >&2; exit 1 ;;
esac
BINARIES+=(/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so /usr/lib/libfido2.so.1 /usr/bin/fido2-token /usr/bin/timeout)
"""
ENV = dict(
    PATH="/usr/bin:/bin",
    LC_ALL="C",
    HOME="/root",
    TERM="dumb",
    SYSTEMD_COLORS="0",
    SYSTEMD_PAGER="cat",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fingerprint():
    with UKI.open("rb") as f:
        return hashlib.file_digest(f, "sha256").digest(), hashlib.sha256(MENU.read_bytes()).digest()


def find_busybox():
    for path in ("/usr/lib/initcpio/busybox", "/usr/bin/busybox"):
        if not os.access(path, os.X_OK) or not Path(path).is_file():
            continue
        st = Path(path).stat()
        require(st.st_uid == 0 and not st.st_mode & 0o022, "Unsafe permissions on " + path)
        probe = subprocess.run(
            [path, "ash", "-c", "exit 0"],
            env=ENV,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
        )
        if probe.returncode == 0:
            print("PASS BusyBox ash at", path, flush=True)
            return path
    raise ValueError("No usable BusyBox ash. Check pacman -Ql mkinitcpio-busybox")


def audit(listing):
    paths = {s.strip().removeprefix("./").lstrip("/") for s in listing.splitlines()}
    required = [
        "/usr/bin/fido2-token",
        PLUGIN,
        FIDO,
        "/usr/bin/cryptsetup",
        "/hooks/encrypt",
        "/usr/lib/libudev.so.1",
        "/usr/lib/libcryptsetup.so.12",
    ]
    required += [
        "/hooks/omarchy-splash",
        "/usr/bin/plymouth",
        "/usr/bin/keyboot-entry",
        "/usr/bin/keyboot-bridge",
        "/usr/lib/omarchy-splash/answer",
    ]
    missing = [s for s in required if s[1:] not in paths]
    for prefix in [
        "usr/lib/systemd/libsystemd-shared-",
        "usr/lib/libcbor.so.",
        "usr/lib/libcrypto.so.",
    ]:
        if not any(path.startswith(prefix) for path in paths):
            missing.append(prefix + "*")
    require(not missing, "Missing archive entries " + ", ".join(missing))


def sections(path):
    """Read only the UKI payload sections. Ignore PE file alignment padding."""
    import struct

    size = path.stat().st_size
    with path.open("rb") as f:

        def read(offset, count):
            require(0 <= offset <= size - count, "Truncated EFI image")
            f.seek(offset)
            data = f.read(count)
            require(len(data) == count, "Short EFI read")
            return data

        require(read(0, 2) == b"MZ", "Invalid EFI header")
        pe = struct.unpack("<I", read(60, 4))[0]
        require(read(pe, 6) == b"PE\0\0\x64\x86", "Expected x86-64 PE image")
        count = struct.unpack("<H", read(pe + 6, 2))[0]
        table = pe + 24 + struct.unpack("<H", read(pe + 20, 2))[0]
        require(1 <= count <= 96, "Unsupported EFI section count")
        result = {}
        for i in range(count):
            name, length, _, raw, pos = struct.unpack("<8sIIII", read(table + 40 * i, 24))
            name = name.rstrip(b"\0")
            require(name != b".profile", "Multiple UKI profiles require review")
            if name not in (b".linux", b".cmdline", b".initrd", b".ucode", b".uname"):
                continue
            require(name not in result and 0 < length <= raw, "Unexpected UKI section layout")
            if name in (b".linux", b".initrd", b".ucode"):
                require(pos + raw <= size, "Truncated UKI payload")
                f.seek(pos)
                h = hashlib.sha256()
                left = length
                while left:
                    block = f.read(min(left, 1024 * 1024))
                    require(block, "Short payload read")
                    h.update(block)
                    left -= len(block)
                result[name] = h.digest()
            else:
                require(length <= 65536, "Unexpected UKI text size")
                result[name] = read(pos, length).rstrip(b"\0\n")
        require(
            {b".linux", b".cmdline", b".initrd"} <= result.keys(),
            "Missing embedded kernel, command line or initramfs. Review Limine settings.",
        )
        return result


def verify(old, new):
    require(old[b".linux"] == new[b".linux"], "Kernel differs from installed UKI")
    require(old[b".cmdline"] == new[b".cmdline"], "Embedded kernel arguments differ")
    require(old.get(b".ucode") == new.get(b".ucode"), "Separate microcode section differs")
    require(old[b".initrd"] != new[b".initrd"], "Unexpected identical initramfs")


def prepare(work):
    old = sections(UKI)
    kernel = Path("/usr/lib/modules", release, "vmlinuz")
    with kernel.open("rb") as f:
        require(
            hashlib.file_digest(f, "sha256").digest() == old[b".linux"],
            "Installed UKI and selected kernel package differ. Check for pending updates.",
        )
    args = old[b".cmdline"]
    require(
        b"splash" in args.split() and b"plymouth.enable=0" not in args.split(),
        "Embedded arguments disable splash",
    )
    require(args and not any(x in args for x in (b"\0", b"\n", b"\r")), "Check embedded arguments")
    options(args, initial[5], initial[1], initial[0])
    (work / "cmdline").write_bytes(args + b"\n")
    (work / "uki.conf").write_text("[UKI]\n")
    print("PASS stock UKI matches selected installed kernel package")
    if args.split() != Path("/proc/cmdline").read_bytes().split():
        print("INFO live arguments differ from embedded arguments. Review before any boot trial.")
    return old


def roster():
    import json, pwd, tomllib

    root = Path("/etc/keylogin-portable")
    for f in [root, root / "Roster.js", root / "config.toml"]:
        st = f.lstat()
        require(
            st.st_uid == 0 and not st.st_mode & 0o022 and not f.is_symlink(),
            "Unexpected KeyLogin ownership or permissions",
        )
    config = tomllib.loads((root / "config.toml").read_text())
    require(
        "initial_session" not in config and config["general"]["service"] == "omarchy-login",
        "Check installed greeter configuration",
    )
    data = json.loads(
        (root / "Roster.js").read_text().strip().removeprefix("var settings = ").removesuffix(";")
    )
    names = data["admin"] + data["user"]
    require(data["admin"] and len(names) == len(set(names)) <= 16, "Check local KeyLogin roster")
    local = Path("/etc/passwd").read_text().splitlines()
    for user in names:
        require(
            re.fullmatch("[a-z_][a-z0-9_-]{0,30}", user)
            and user not in ("root", "greeter")
            and any(x.startswith(user + ":") for x in local)
            and 1000 <= pwd.getpwnam(user).pw_uid < 60000,
            "Expected a local login account",
        )
    require(len({pwd.getpwnam(n).pw_uid for n in names}) == len(names), "Duplicate account UID")
    return names


LOADER = r"""
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
int main(int argc, char **argv) {
    if(argc==2 && !strcmp(argv[1],"--stamp")) {
        struct timespec ts;
        if(clock_gettime(CLOCK_BOOTTIME,&ts)) return 3;
        printf("%lld\n",(long long)ts.tv_sec*1000000LL+ts.tv_nsec/1000);
        return 0;
    }
    const char *names[]={"/usr/lib/libfido2.so.1","/usr/lib/libcryptsetup.so.12",
      "/usr/lib/cryptsetup/libcryptsetup-token-systemd-fido2.so"};
    const char *symbols[]={"fido_dev_get_assert","crypt_activate_by_token_pin","cryptsetup_token_open_pin"};
    for(int i=0;i<3;i++){
        void *h=dlopen(names[i],RTLD_NOW|RTLD_LOCAL);
        if(!h || !dlsym(h,symbols[i])) {
            fprintf(stderr,"Load failed for %s: %s\n",names[i],dlerror());
            return 1;
        }
    }
    puts("PASS image libraries and FIDO2 PIN entry point loaded");
    return 0;
}
"""


def runtime(work, image, env):
    tree = work / "tree"
    tree.mkdir()
    print("Extracting temporary image for isolated runtime check...", flush=True)
    subprocess.run(
        ["/usr/bin/lsinitcpio", "-x", image],
        cwd=tree,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=150,
    )
    require(
        (tree / "hooks/encrypt").read_text() == (work / "encrypt").read_text(),
        "Unexpected archived hook",
    )
    require((tree / "usr/bin/keyboot-probe").read_text() == PROBE, "Unexpected diagnostic helper")
    for name, content in extras.items():
        require(
            (tree / "usr/lib" / ("keyboot-" + name)).read_text() == content,
            "Archived runtime file changed",
        )
    for filename in ["shell.qml", "Splash.qml"]:
        require(
            (tree / "usr/lib/omarchy-splash/ui" / filename).read_bytes()
            == (work / filename).read_bytes(),
            "Graphical changes absent",
        )
    require(
        (tree / "usr/bin/keyboot-entry").read_bytes() == (HERE / "entry.sh").read_bytes()
        and digest(tree / "usr/bin/keyboot-bridge") == digest(work / "keyboot-bridge"),
        "Unexpected bridge",
    )
    print("PASS extracted graphical components")
    print("PASS extracted hook, PAM service, account binding and greeter")
    subprocess.run(
        ["/usr/bin/chroot", tree, "/usr/bin/keyboot-load"],
        env=env,
        check=True,
        stdin=subprocess.DEVNULL,
        timeout=15,
    )
    print("PASS extracted libraries and FIDO2 entry point loaded without a key")


import re

HOOK = Path("/usr/lib/initcpio/hooks/encrypt")
PROBE = r"""#!/usr/bin/ash
# No interactive input, disk access, enrollment or authentication.
/usr/bin/keyboot-load >/dev/null 2>&1 || exit 11
n=0
while [ "$n" -lt 6 ]; do
    rc=0
    rows=$(/usr/bin/fido2-token -L 2>/dev/null) || rc=$?
    if [ -n "$rows" ]; then break; fi
    sleep 1
    n=$((n+1))
done
[ "$rc" -eq 0 ] || exit 19
[ -n "$rows" ] || exit 12
case "$rows" in
  *'
'*) exit 13 ;;
esac
node=${rows%%:*}
case "$node" in /dev/hidraw[0-9]*) ;; *) exit 15 ;; esac
[ -c "$node" ] || exit 15
info=$(/usr/bin/fido2-token -I "$node" 2>/dev/null) || exit 16
case "$info" in *hmac-secret*) ;; *) exit 17 ;; esac
case "$info" in *clientPin*) ;; *) exit 18 ;; esac
exit 0
"""
INSERT = r"""
    # On any failure continue through the original encrypt hook.
    if [ ! -e /dev/mapper/@MAPPER@ ]; then
        (
            rc=0
            disk=/dev/disk/by-uuid/@UUID@
            n=0
            while [ ! -b "$disk" ] && [ "$n" -lt 8 ]; do sleep 1; n=$((n+1)); done
            [ -b "$disk" ] && [ "$(/usr/bin/cryptsetup luksUUID "$disk" 2>/dev/null)" = '@UUID@' ] || rc=20
            if [ "$rc" = 0 ]; then
                while :; do
                    rc=0
                    plymouth --ping 2>/dev/null || { rc=45; break; }
                    plymouth ask-for-password --number-of-tries=1 --command=/usr/bin/keyboot-entry || rc=$?
                    [ ! -b /dev/mapper/@MAPPER@ ] || break
                    case "$rc" in
                        10|12|13|14|15|19|23|30|31|32|46|47|48|124|137) continue ;;
                        *) break ;;
                    esac
                done
            fi
            if [ -b /dev/mapper/@MAPPER@ ]; then
                if [ "$rc" != 0 ] || [ ! -f /run/keyboot-match/account ]; then rc=40; fi
            else
                plymouth quit 2>/dev/null || :
                [ "$rc" != 0 ] || rc=22
            fi
            if [ "$rc" = 0 ]; then
                (

                    umask 022
                    dir=/run/keyboot-portable
                    stamp=$(/usr/bin/keyboot-load --stamp) || exit 1
                    read -r boot </proc/sys/kernel/random/boot_id || exit 1
                    mkdir "$dir" || exit 1
                    read -r account token </run/keyboot-match/account || exit 1
                    printf '%s\n' "$account" >"$dir/account" || exit 1
                    for name in greeter.py config.toml pam runtime.conf fallback; do
                        cat "/usr/lib/keyboot-$name" >"$dir/$name" || exit 1
                    done
                    mkdir -p /run/systemd/system/greetd.service.d || exit 1
                    umask 077
                    for name in claim.py binding; do
                        cat "/usr/lib/keyboot-$name" >"$dir/$name" || exit 1
                    done
                    printf 'fido-v1 %s %s %s %s\n' "$boot" "$account" "$stamp" "$token" >"$dir/pending" || exit 1
                    mv "$dir/runtime.conf" /run/systemd/system/greetd.service.d/99-keyboot-portable.conf
                ) || printf '<5>KeyBoot handoff preparation failed\n' >/dev/kmsg 2>/dev/null || :
            fi
            printf '<5>KeyBoot result=%s\n' "$rc" >/dev/kmsg 2>/dev/null || :
            [ "$rc" != 40 ] || exit 0
            exit "$rc"
        ) </dev/console >/dev/console 2>&1 && return 0
        echo 'KeyBoot FIDO2 unavailable. Returning to the normal disk passphrase prompt.' >/dev/console
    fi
"""


def patch_hook(raw):
    matches = list(
        re.finditer(r"(?m)^[ \t]*(?:function[ \t]+)?run_hook[ \t]*\([ \t]*\)[ \t\n]*\{[ \t]*$", raw)
    )
    require(len(matches) == 1, "Unknown encrypt hook layout")
    i = matches[0].end()
    code = INSERT.replace("@UUID@", initial[1]).replace("@MAPPER@", initial[5])
    return raw[:i] + code + raw[i:]


def private_build(work, cmd, env):
    hook = work / "encrypt"
    require(
        not HOOK.is_symlink() and HOOK.stat().st_uid == 0 and not HOOK.stat().st_mode & 0o022,
        "Unexpected encrypt hook ownership",
    )
    hook.write_text(patch_hook(HOOK.read_text()))
    hook.chmod(0o755)
    for f in [hook, work / "keyboot-probe", HERE / "entry.sh"]:
        subprocess.run([find_busybox(), "ash", "-n", f], env=env, check=True)
    return subprocess.run(
        [
            "/usr/bin/unshare",
            "--mount",
            "--propagation",
            "private",
            "--",
            "/usr/bin/bash",
            "-ec",
            'mount --bind "$1" "$2"; mount --bind "$3" "$4"; mount --bind "$5" "$6"; shift 6; exec "$@"',
            "keyboot",
            hook,
            HOOK,
            work / "shell.qml",
            ANSWER.parent / "ui/shell.qml",
            work / "Splash.qml",
            ANSWER.parent / "ui/Splash.qml",
            *cmd,
        ],
        env=env,
        cwd=work,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
    )


def blake(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "blake2b").hexdigest()


def discover(text, boot):
    # Only the default entry or the stock entry immediately after our block.
    groups = re.split(r"(?m)^[ \t]*/+[^\n]*", text)
    nums = re.findall(r"(?im)^\s*default_entry\s*:\s*([0-9]+)\s*$", groups[0])
    require(
        len(nums) == 1 and 0 < int(nums[0]) < len(groups), "Expected one explicit Limine default"
    )
    index = int(nums[0])

    def path(n):
        require(n < len(groups), "Missing default UKI")
        paths = re.findall(r"(?im)^[ \t]*(?:image_)?path[ \t]*:[ \t]*([^\r\n#]+)", groups[n])
        require(len(paths) == 1, "Ambiguous Limine path")
        return paths[0].strip()

    candidate = path(index)
    if re.fullmatch(r"boot\(\):/+EFI/kb30[ab]\.efi", candidate):
        candidate = path(index + 1)
    match = re.fullmatch(r"boot\(\):/+EFI/Linux/([a-zA-Z0-9_+-][a-zA-Z0-9_+.-]*\.efi)", candidate)
    require(match, "Expected default UKI directly under EFI/Linux")
    return boot / "EFI/Linux" / match[1]


def verified_entry(text):
    # Match the entire installed path, never a basename in a snapshot.
    groups = [{}]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("/"):
            groups.append({})
            continue
        k, sep, v = line.partition(":")
        if sep:
            groups[-1].setdefault(k.strip().lower(), []).append(v.strip())
    hits = []
    for number, group in enumerate(groups[1:], 1):
        paths = group.get("path", []) + group.get("image_path", [])
        for value in paths:
            path, mark, suffix = value.partition("#")
            if not re.fullmatch(r"boot\(\):/+EFI/Linux/" + re.escape(UKI.name), path.strip(), re.I):
                continue
            require(
                len(paths) == 1
                and len(group.get("protocol", [])) == 1
                and group["protocol"][0].lower() in ("efi", "uefi", "efi_chainload"),
                "Unexpected protocol or multiple paths on installed EFI entry",
            )
            require(
                mark and re.fullmatch("[a-fA-F0-9]{128}", suffix),
                "Expected the reported BLAKE2b-512 suffix. Nothing staged.",
            )
            require(
                suffix.lower() == blake(UKI),
                "Installed image differs from Limine hash. Nothing staged.",
            )
            hits.append(number)
    require(len(hits) == 1, "Expected one exact installed UKI entry. Found " + str(len(hits)))

    return hits[0]


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build(work):
    (work / "keyboot-probe").write_text(PROBE)
    source = work / "load.c"
    source.write_text(LOADER)
    probe = work / "keyboot-load"
    subprocess.run(
        ["/usr/bin/cc", "-Wall", "-O2", source, "-o", probe, "-ldl"],
        env=dict(ENV, TMPDIR=str(work)),
        cwd=work,
        check=True,
        timeout=30,
    )
    import base64, runpy

    graph = runpy.run_path(str(HERE / "graphical.py"))
    for name, content in graph["render"]().items():
        path = ANSWER.parent / "ui" / name
        require(
            not path.is_symlink() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022,
            "Unsafe splash source",
        )
        (work / name).write_text(content)
    (work / "binding.h").write_text(header(initial, sections(UKI)[b".cmdline"]))
    bridge = work / "keyboot-bridge"
    subprocess.run(
        [
            "/usr/bin/cc",
            "-Wall",
            "-O2",
            "-Werror=implicit-function-declaration",
            "-I",
            work,
            HERE / "bridge.c",
            "-o",
            bridge,
            "-lcryptsetup",
            "-lfido2",
            "-lcrypto",
            "-ljson-c",
        ],
        env=dict(ENV, TMPDIR=str(work)),
        cwd=work,
        check=True,
        timeout=45,
    )
    extra_args = [
        "-I",
        str(HERE / "entry.sh") + ":/usr/bin/keyboot-entry:755",
        "-I",
        str(bridge) + ":/usr/bin/keyboot-bridge:755",
    ]
    for name, content in extras.items():
        f = work / ("keyboot-" + name)
        f.write_text(content)
        extra_args.extend(["-I", str(f) + ":/usr/lib/keyboot-" + name + ":644"])
    old = prepare(work)
    config = work / "stage.conf"
    config.write_text(CONFIG)
    image = work / "keyboot-test.efi"
    env = dict(ENV, TMPDIR=str(work))
    print("Building disposable UKI for the selected installed kernel...", flush=True)
    p = private_build(
        work,
        [
            "/usr/bin/mkinitcpio",
            "--nopost",
            "-n",
            "-c",
            config,
            "-k",
            release,
            "-U",
            image,
            *extra_args,
            "-I",
            str(work / "keyboot-probe") + ":/usr/bin/keyboot-probe:755",
            "-I",
            str(probe) + ":/usr/bin/keyboot-load:755",
            "--cmdline",
            work / "cmdline",
            "--ukiconfig",
            work / "uki.conf",
        ],
        env,
    )
    if p.returncode:
        print((p.stdout + p.stderr).replace(str(work), "<temp>")[-1800:])
        raise ValueError("mkinitcpio failed")
    warnings = [s for s in (p.stdout + p.stderr).splitlines() if "WARNING" in s or "ERROR" in s]
    for line in warnings[:10]:
        print(line.replace(str(work), "<temp>"))
    require(not any("ERROR" in s for s in warnings), "Build reported errors")
    verify(old, sections(image))
    print("PASS identical kernel and embedded arguments, new initramfs")
    listing = subprocess.check_output(
        ["/usr/bin/lsinitcpio", "-l", image], env=env, cwd=work, text=True, errors="replace"
    )
    audit(listing)
    require("usr/bin/keyboot-load" in listing, "Temporary check executable missing")
    print(f"PASS temporary image {image.stat().st_size / 2**20:.1f} MiB, required entries present")

    runtime(work, image, env)


import json, stat, resource

need = require


def read(*args):
    p = subprocess.run(
        ["/usr/bin/" + args[0], *args[1:]],
        env=ENV,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=40,
    )
    need(p.returncode == 0, args[0] + " failed, exit " + str(p.returncode))
    return p.stdout.strip()


def target():
    mounted = read("findmnt", "-n", "-o", "SOURCE", "--target", "/").split("[", 1)[0]
    need(mounted.startswith("/dev/"), "Expected a local root")
    dm = Path(mounted).resolve(strict=True)
    need(re.fullmatch("dm-[0-9]+", dm.name) and dm.is_block_device(), "Expected device mapper root")
    base = Path("/sys/class/block") / dm.name
    name = (base / "dm/name").read_text().strip()
    need(
        re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,126}", name)
        and os.path.samefile(dm, Path("/dev/mapper") / name),
        "Unexpected mapper name",
    )
    ident = (base / "dm/uuid").read_text().strip().lower()
    slaves = list((base / "slaves").iterdir())
    need(len(slaves) == 1, "Expected one encrypted root partition")
    dev = Path("/dev") / slaves[0].name
    need(stat.S_ISBLK(dev.lstat().st_mode), "Invalid root device")
    uuid = read("cryptsetup", "luksUUID", dev)
    need(
        re.fullmatch("[a-f0-9-]{36}", uuid)
        and ident == "crypt-luks2-" + uuid.replace("-", "") + "-" + name.lower(),
        "Live mapping and LUKS2 volume identity differ",
    )
    return dev, uuid, name


def metadata(dev):
    return json.loads(read("cryptsetup", "luksDump", "--dump-json-metadata", dev))


def credentials(data):
    import base64

    found = {}
    used = set()
    for tid, t in data["tokens"].items():
        if t.get("type") != "systemd-fido2":
            continue
        slots = t.get("keyslots", [])
        require(
            len(slots) == 1
            and slots[0] in data["keyslots"]
            and all(re.fullmatch(r"0|[1-9][0-9]*", s) and int(s) < 32 for s in (tid, slots[0])),
            "Invalid token or slot number",
        )
        require(
            t.get("fido2-clientPin-required") is True
            and t.get("fido2-up-required") is True
            and t.get("fido2-uv-required") is False
            and t.get("fido2-rp", "io.systemd.cryptsetup") == "io.systemd.cryptsetup",
            "Unsupported FIDO2 policy",
        )
        raw = base64.b64decode(t["fido2-credential"], validate=True)
        fp = hashlib.sha256(raw).hexdigest()
        require(
            0 < len(raw) <= 2048 and fp not in found and slots[0] not in used,
            "Ambiguous credential or slot",
        )
        used.add(slots[0])
        found[fp] = (int(tid), int(slots[0]))
    require(found, "No enrolled FIDO2 PIN and touch credential")
    return found


def policy(data, cfg, names):
    require(
        set(cfg) == {"accounts", "recovery_slot"} and type(cfg["accounts"]) == dict,
        "Check /etc/keyboot.toml",
    )
    found = credentials(data)
    recovery = cfg["recovery_slot"]
    require(
        type(recovery) == int
        and 0 <= recovery < 32
        and str(recovery) in data["keyslots"]
        and all(str(recovery) not in t.get("keyslots", []) for t in data["tokens"].values()),
        "Choose an existing, separate passphrase slot",
    )
    routes = []
    for fp, user in sorted(cfg["accounts"].items()):
        require(
            fp in found
            and user in names
            and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", user)
            and user not in ("root", "greeter"),
            "Unknown credential or account",
        )
        routes.append((*found[fp], user, fp))
    require(routes, "Explicit credential mapping required")
    return routes, recovery


def state():
    import tomllib

    dev, uuid, mapper = target()
    data = metadata(dev)
    cfg = tomllib.loads(trusted(Path("/etc/keyboot.toml")).read_text())
    routes, recovery = policy(data, cfg, roster())
    require(
        read("findmnt", "-n", "-o", "FSTYPE", "--target", "/run") == "tmpfs", "Expected tmpfs /run"
    )
    require(shutil.disk_usage("/run").free > 128 * 1024**2, "Insufficient space on /run")
    return dev, uuid, routes, recovery, data, mapper


def device_selector(value, uuid, dev, source):
    def insist(ok, message):
        require(ok, source + ": " + message)

    if value.startswith(("UUID=", "/dev/disk/by-uuid/")):
        actual = value.removeprefix("UUID=").removeprefix("/dev/disk/by-uuid/")
        insist(
            value in ("UUID=" + uuid, "/dev/disk/by-uuid/" + uuid) and actual == uuid,
            "LUKS UUID mismatch",
        )
        kind = "UUID"
    elif value.startswith(("PARTUUID=", "/dev/disk/by-partuuid/")):
        insist(dev is not None, "Missing verified backing partition")
        raw = (
            value.split("=", 1)[1]
            if value.startswith("PARTUUID=")
            else value[len("/dev/disk/by-partuuid/") :]
        )
        insist(
            re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", raw),
            "Expected a GPT partition UUID",
        )
        expected = read("blkid", "-p", "-s", "PART_ENTRY_UUID", "-o", "value", dev)
        insist(raw.lower() == expected.lower(), "PARTUUID differs from live root partition")
        path = Path("/dev/disk/by-partuuid") / raw.lower()
        insist(
            path.is_block_device() and os.path.samefile(path, dev),
            "PARTUUID link does not resolve to the live root partition",
        )
        kind = "PARTUUID"
    elif dev is not None and value == str(dev):
        insist(dev.is_block_device(), "Invalid backing device")
        kind = "direct device"
    else:
        raise ValueError(
            source
            + ": unsupported cryptdevice selector (expected UUID, PARTUUID or verified device)"
        )
    if dev is not None:
        link = Path("/dev/disk/by-uuid") / uuid
        insist(
            link.is_block_device() and os.path.samefile(link, dev),
            "LUKS link differs from live root partition",
        )
        if source in ("Limine", "UKI"):
            print("PASS", source, kind, "matches the live encrypted root")


def options(args, mapper, uuid, dev=None, source="kernel arguments"):
    fields = args.decode().split()
    roots = [v for v in fields if v.startswith("root=")]
    crypt = [
        v.removeprefix("cryptdevice=").split(":") for v in fields if v.startswith("cryptdevice=")
    ]
    require(
        roots == ["root=/dev/mapper/" + mapper],
        source
        + ": expected exactly one matching root= mapper, found "
        + str(len(roots))
        + " root fields",
    )
    require(len(crypt) == 1, source + ": expected one cryptdevice= field, found " + str(len(crypt)))
    require(len(crypt[0]) in (2, 3), source + ": malformed cryptdevice fields")
    require(crypt[0][1] == mapper, source + ": cryptdevice mapper mismatch")
    device_selector(crypt[0][0], uuid, dev, source)
    flags = {
        "allow-discards": "CRYPT_ACTIVATE_ALLOW_DISCARDS",
        "no-read-workqueue": "CRYPT_ACTIVATE_NO_READ_WORKQUEUE",
        "no-write-workqueue": "CRYPT_ACTIVATE_NO_WRITE_WORKQUEUE",
    }
    opts = crypt[0][2].split(",") if len(crypt[0]) == 3 and crypt[0][2] else []
    require(all(v in flags for v in opts), "Unsupported cryptdevice flags")
    return "|".join(flags[v] for v in opts) or "0"


def header(current, args):
    _, uuid, routes, recovery, _, mapper = current
    lines = [
        f'#define VOLUME_UUID "{uuid}"',
        '#define DISK "/dev/disk/by-uuid/" VOLUME_UUID',
        f'#define MAPPER "{mapper}"',
        f"#define RECOVERY {recovery}",
        "#define OPTIONS " + options(args, mapper, uuid, current[0]),
        "struct route { int token, slot; const char *account; unsigned char expected[32]; };",
        "static const struct route routes[] = {",
    ]
    for tid, sid, user, fp in routes:
        values = ",".join(map(str, bytes.fromhex(fp)))
        lines.append('    {%d,%d,"%s",{%s}},' % (tid, sid, user, values))
    return "\n".join(lines + ["};", ""])


HERE = Path(__file__).resolve().parent
DROP = """[Service]
ExecStart=
ExecStart=/usr/bin/greetd -c /run/keyboot-portable/config.toml
BindReadOnlyPaths=
BindReadOnlyPaths=/run/keyboot-portable/pam:/etc/pam.d/omarchy-login
"""


def render(pam, config, names):
    import tomllib

    c = tomllib.loads(config)
    command = "/etc/keylogin-portable/greeter " + names[0]
    users = ":".join(names)
    require(
        c["default_session"] == dict(command=command, user="greeter")
        and c["terminal"]["vt"] == 1
        and c["general"]["service"] == "omarchy-login"
        and "initial_session" not in c
        and config.count(command) == 1,
        "Unknown KeyLogin session",
    )
    guards = [
        "auth requisite pam_succeed_if.so quiet user in " + users,
        "auth requisite pam_securetty.so",
        "auth requisite pam_nologin.so",
        "auth requisite pam_shells.so",
        "auth requisite pam_faillock.so preauth silent deny=10 unlock_time=120",
        "auth required pam_env.so",
    ]
    prefix = "#%PAM-1.0\n" + "\n".join(guards) + "\n"
    require(
        pam.startswith(prefix)
        and ("account requisite pam_succeed_if.so quiet user in " + users) in pam.splitlines()
        and all(
            re.search(r"(?m)^" + s + r"\s+include\s+greetd\s*$", pam)
            for s in ("account", "session")
        ),
        "Unrecognized KeyLogin PAM protections",
    )
    rule = "auth [success=done default=ignore] pam_exec.so quiet quiet_log /usr/bin/python3 -I -S /run/keyboot-portable/claim.py\n"
    return prefix + rule + pam[len(prefix) :], config.replace(
        command, "/usr/bin/python3 -I -S /run/keyboot-portable/greeter.py"
    )


def payload():
    import pwd

    path = Path("/etc/keylogin-portable")
    pam, config = render(
        (path / "omarchy-login").read_text(), (path / "config.toml").read_text(), roster()
    )
    drop = Path("/etc/systemd/system/greetd.service.d/90-keylogin-portable.conf")
    require(
        str(drop)
        in read("systemctl", "show", "greetd.service", "-p", "DropInPaths", "--value").split(),
        "KeyLogin override is not active",
    )
    mount = "/etc/keylogin-portable/omarchy-login:/etc/pam.d/omarchy-login"
    require(
        "BindReadOnlyPaths=" + mount in drop.read_text()
        and "ExecStart=/usr/bin/greetd -c /etc/keylogin-portable/config.toml" in drop.read_text(),
        "Unexpected installed override",
    )

    protected = [
        path / "LoginFlow.qml",
        path / "LoginView.qml",
        path / "shell.qml",
        Path("/etc/keyboot.toml"),
        Path("/etc/fido2/fido2"),
        drop,
        path / "omarchy-login",
        path / "config.toml",
        path / "Roster.js",
        path / "greeter",
        Path("/usr/share/omarchy/default/splash/login-session"),
    ]
    for f in protected + [
        Path("/usr/lib/security/pam_exec.so"),
        Path("/usr/bin/python3").resolve(strict=True),
    ]:
        st = f.lstat()
        require(
            st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022,
            "Check protected file " + str(f),
        )
    accounts = {r[2]: pwd.getpwnam(r[2]).pw_uid for r in initial[2]}
    binding = dict(
        accounts=accounts,
        uuid=initial[1],
        mapper=initial[5],
        routes=initial[2],
        recovery=initial[3],
        metadata=hashlib.sha256(json.dumps(initial[4], sort_keys=True).encode()).hexdigest(),
        files={str(f): digest(f) for f in protected},
        pam=hashlib.sha256(pam.encode()).hexdigest(),
    )
    files = {
        "fallback": roster()[0] + "\n",
        "pam": pam,
        "config.toml": config,
        "binding": json.dumps(binding),
        "runtime.conf": DROP,
    }
    for name in ["claim.py", "greeter.py"]:
        files[name] = (HERE / name).read_text()
        compile(files[name], name, "exec")
    print("PASS configured account bindings, installed PAM guards and session command")
    return files


def private_lab(files):
    """Use an isolated PAM directory with a deny-only fallback, no session API."""
    import ctypes as c, time

    lib = c.CDLL("libpam.so.0")
    ptr = c.c_void_p
    string = c.c_char_p
    callback = c.CFUNCTYPE(c.c_int, c.c_int, ptr, ptr, ptr)

    class Conversation(c.Structure):
        _fields_ = [("func", callback), ("data", ptr)]

    conv = Conversation(callback(lambda *args: 19), None)
    lib.pam_start_confdir.argtypes = [
        string,
        string,
        c.POINTER(Conversation),
        string,
        c.POINTER(ptr),
    ]
    for fn in (lib.pam_authenticate, lib.pam_end):
        fn.argtypes = [ptr, c.c_int]
    with tempfile.TemporaryDirectory(dir="/run", prefix="keyboot-private-") as name:
        d = Path(name)
        # Test a private copy. Redirect only trial paths unavailable until cold boot.
        replacements = {
            "/run/keyboot-portable": name,
            "/etc/pam.d/omarchy-login": name + "/trial-pam",
            "/var/lib/keyboot-portablea.sha256": name + "/receipt",
            "/boot/EFI/kb30a.efi": name + "/image",
            "/boot/limine.conf": name + "/menu",
        }
        helper = (
            files["claim.py"]
            .replace("kb30b.efi", "kb30a.efi")
            .replace("keyboot-portableb.sha256", "keyboot-portablea.sha256")
        )
        for old, new in replacements.items():
            require(old in helper, "Unexpected claim source")
            helper = helper.replace(old, new)
        (d / "claim.py").write_text(helper)
        (d / "binding").write_text(files["binding"])
        (d / "trial-pam").write_text(files["pam"])
        (d / "image").write_text("private fixture")
        (d / "receipt").write_text(digest(d / "image"))
        (d / "menu").write_text("/EFI/kb30a.efi#fixture")
        rule = next(
            row for row in files["pam"].splitlines() if "/run/keyboot-portable/claim.py" in row
        )
        (d / "omarchy-login").write_text(
            rule.replace("/run/keyboot-portable", name) + "\nauth requisite pam_deny.so\n"
        )

        def attempt(expected, user):
            handle = ptr()
            rc = lib.pam_start_confdir(
                b"omarchy-login", user.encode(), c.byref(conv), os.fsencode(d), c.byref(handle)
            )
            require(rc == 0, "Private PAM setup failed")
            try:
                rc = lib.pam_authenticate(handle, 1)
            finally:
                lib.pam_end(handle, rc)
            require(
                (rc == 0) == expected and not (d / "pending").exists(),
                "Private PAM claim mismatch, PAM status " + str(rc),
            )

        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()

        def issue(age, user, token):
            stamp = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000 - age
            (d / "pending").write_text(f"fido-v1 {boot} {user} {stamp} {token}\n")

        binding = json.loads(files["binding"])
        for token, _, user, _ in binding["routes"]:
            other = next((name for name in binding["accounts"] if name != user), None)
            if other is not None:
                issue(0, other, token)
                attempt(False, other)
                require(not (d / "accepted").exists(), "Wrong token owner accepted")
            issue(0, user, token)
            attempt(True, user)
            require((d / "accepted").exists(), "No private acceptance record")
            attempt(False, user)
            (d / "accepted").unlink()
            issue(31000000, user, token)
            attempt(False, user)
            require(not (d / "accepted").exists(), "Stale claim succeeded")
        print(
            "PASS private Linux PAM helper, live enrollment metadata, replay and expiry. No session started."
        )


def select_kernel(wanted, root=Path("/usr/lib/modules")):
    candidates = []
    for image in root.glob("*/vmlinuz"):
        k = image.parent.name
        pkg = image.parent / "pkgbase"
        if not (pkg.is_file() and pkg.read_text().strip()):
            continue
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", k), "Invalid kernel directory")
        require(not image.is_symlink() and image.is_file(), "Unexpected kernel link")
        if digest(image) == wanted.hex():
            candidates.append(k)
    require(len(candidates) == 1, "Expected one installed kernel matching the stock UKI")
    return candidates[0]


def trusted(f):
    st = f.lstat()
    require(
        stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
        "Unsafe file " + f.name,
    )
    return f


def compatible(old, new):
    for name in ("accounts", "mapper", "routes", "recovery", "uuid", "metadata"):
        require(old[name] == new[name], "Unexpected change in volume or account binding: " + name)


def session(files):
    bind = "/etc/pam.d/omarchy-login"

    def prop(name):
        return read("systemctl", "show", "greetd.service", "-p", name, "--value")

    drops = prop("DropInPaths").split()
    require(not any("/run/" in f for f in drops), "Start from a normal KeyLogin boot")
    base = Path("/etc/keylogin-portable")
    prefix = str(base / "omarchy-login")
    cmd = "/usr/bin/greetd -c "
    require(
        cmd + str(base / "config.toml") in prop("ExecStart") and prop("ActiveState") == "active",
        "Unexpected greeter",
    )
    require(
        prop("BindReadOnlyPaths")
        in [prefix + ":" + bind + opt for opt in ("", ":rbind", ":norbind")],
        "Unknown PAM mount",
    )


import fcntl, contextlib, time

BOOT = Path("/boot")
ROOT = Path("/var/lib/keyboot-portable")
STATE = ROOT / "state.json"
PAC = Path("/etc/pacman.d/hooks/zzz-keyboot-refresh.hook")
UNIT = Path("/etc/systemd/system/keyboot-refresh.service")
DB = Path("/var/lib/pacman/db.lck")
LOCK = Path("/run/lock/boot-partition.lock")
PROGRAM = [
    "keyboot.py",
    "claim.py",
    "greeter.py",
    "bridge.c",
    "retry.h",
    "entry.sh",
    "graphical.py",
]
HOOK_DATA = b"""[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Package
Target = *

[Action]
Description = Schedule KeyBoot image check after package updates
When = PostTransaction
Exec = /usr/bin/systemctl --no-block start keyboot-refresh.service
"""
UNIT_DATA = b"""[Unit]
Description=Validate and refresh KeyBoot after package transactions
RequiresMountsFor=/boot /var/lib/keyboot-portable
[Service]
Type=oneshot
TimeoutStartSec=20min
UMask=0077
ExecStart=/usr/bin/python3 -I /var/lib/keyboot-portable/keyboot.py auto
"""


def slotfile(slot):
    require(slot in ("a", "b"), "Invalid image slot")
    return BOOT / "EFI" / ("kb30" + slot + ".efi")


def receipt(slot):
    return ROOT.parent / ("keyboot-portable" + slot + ".sha256")


def absent(p):
    return not os.path.lexists(p)


def syncdir(d):
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, old=None, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".kb30-", delete=False) as t:
        temp = Path(t.name)
        try:
            if path != MENU:
                os.fchmod(t.fileno(), mode)
            t.write(data)
            t.flush()
            os.fsync(t.fileno())
            require(temp.read_bytes() == data, "Temporary file verification failed")
            if old is None:
                require(absent(path), "Refusing to overwrite " + path.name)
            else:
                require(
                    not path.is_symlink() and path.read_bytes() == old,
                    "Concurrent change to " + path.name,
                )
            os.replace(temp, path)
            syncdir(path.parent)
        finally:
            temp.unlink(missing_ok=True)


def save(st):
    data = json.dumps(st, sort_keys=True).encode()
    write(STATE, data, None if absent(STATE) else trusted(STATE).read_bytes())


def load_state():
    s = ROOT.lstat()
    require(
        stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o077,
        "Unsafe install directory",
    )
    obj = json.loads(trusted(STATE).read_text())
    require(obj["version"] == 30 and set(obj["slots"]) <= {"a", "b"}, "Unknown state version")
    return obj


@contextlib.contextmanager
def locked(path, deadline=30):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        s = os.fstat(fd)
        require(
            stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1,
            "Unsafe lock file",
        )
        end = time.monotonic() + deadline
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < end, "Timed out waiting for " + path.name)
                time.sleep(0.25)
        require(os.path.samestat(s, path.lstat()), "Lock changed while waiting")
        yield
    finally:
        os.close(fd)


def stock(text):
    index = verified_entry(text)
    require(
        not re.search(r"(?i)/EFI/kb[0-9]+[ab]?\.efi|^\s*/+KeyBoot\b", text, re.M | re.ASCII),
        "Unrecognized KeyBoot entry",
    )
    sections = list(re.finditer(r"(?m)^([ \t]*)(/+)[^\n]*", text))
    first, second = sections[0], sections[index - 1]
    require(len(first[2]) == 1 and len(second[2]) >= 1, "Unsupported Limine section layout")
    head = text[: first.start()]
    require(
        re.findall(r"(?im)^\s*default_entry\s*:\s*(\S+)", head) == [str(index)],
        "Stock UKI must be default",
    )
    require(
        not re.search(r"(?im)^\s*remember_last_entry\s*:\s*yes", head),
        "Remember-last-entry enabled",
    )
    require(not re.search(r"(?im)^\s*timeout\s*:\s*0\s*$", head), "Menu unavailable")
    part = text[second.end() : sections[index].start() if len(sections) > index else len(text)]
    args = re.findall(r"(?im)^[ \t]*cmdline[ \t]*:[ \t]*([^\r\n]+)", part)
    require(
        len(args) == 1 and args[0].strip() and not args[0].rstrip().endswith("\\"),
        "Unexpected stock arguments",
    )
    return second.start(), second[1] + second[2], args[0]


def render_slot(raw, slot, hashval):
    text = raw.decode()
    at, depth, args = stock(text)
    nl = "\r\n" if "\r\n" in text else "\n"
    entry = nl.join(
        [
            depth + "KeyBoot",
            "    protocol: efi",
            "    path: boot():/EFI/" + slotfile(slot).name + "#" + hashval,
            "    cmdline: " + args,
            "",
        ]
    )
    out = (text[:at] + entry + text[at:]).encode()
    require(
        verified_entry(out.decode()) == verified_entry(text) + 1,
        "Original Omarchy entry moved unexpectedly",
    )
    return out, entry.encode()


def strip_slot(raw, st):
    found = []
    for slot, item in st["slots"].items():
        block = item["entry"].encode()
        require(block and raw.count(block) <= 1, "Duplicate KeyBoot block")
        if block in raw:
            found.append((slot, block))
    require(len(found) <= 1, "Conflicting KeyBoot entries")
    slot, block = found[0] if found else (None, None)
    rest = raw.replace(block, b"", 1) if block else raw
    stock(rest.decode())
    if slot:
        require(
            verified_entry(raw.decode()) == verified_entry(rest.decode()) + 1
            and raw.index(block) == stock(rest.decode())[0],
            "Unrecognized ordering of managed entry",
        )
    return rest, slot


def verify_slot(st, slot):
    item = st["slots"][slot]
    image = slotfile(slot)
    require(
        not image.is_symlink()
        and image.is_file()
        and digest(image) == item["sha"]
        and trusted(receipt(slot)).read_text().strip() == item["sha"]
        and blake(image) == item["b2"],
        "Image or receipt changed for " + slot,
    )


def inputs(files):
    h = hashlib.sha256()
    for p in [
        UKI,
        HOOK,
        ANSWER,
        ANSWER.parent / "ui/shell.qml",
        ANSWER.parent / "ui/Splash.qml",
        Path("/usr/lib/libcryptsetup.so.12"),
        Path(FIDO),
        Path(PLUGIN),
        Path("/usr/bin/mkinitcpio"),
        Path("/etc/mkinitcpio.conf"),
        *sorted(Path("/etc/mkinitcpio.conf.d").glob("*.conf")),
    ]:
        h.update(str(p).encode())
        h.update(digest(p).encode())
    h.update(json.dumps(files, sort_keys=True).encode())
    return h.hexdigest()


def guard():
    require(absent(DB), "Package transaction in progress")
    require(not any(BOOT.glob("keyboot*-original.bak")), "Unresolved menu backup")
    require(os.path.ismount(BOOT) and not MENU.is_symlink() and not UKI.is_symlink(), "Check ESP")
    arch = {"x86_64": "x64", "aarch64": "aa64", "riscv64": "riscv64"}.get(os.uname().machine)
    require(arch, "Unknown EFI architecture")
    for flag in Path("/sys/firmware/efi/efivars").glob("SecureBoot-*"):
        require(
            flag.read_bytes()[4:] == bytes([0]),
            "Unsigned image builder does not support Secure Boot",
        )
    require(
        digest(Path("/usr/share/limine") / ("BOOT" + arch.upper() + ".EFI"))
        == digest(BOOT / "EFI/limine" / ("limine_" + arch + ".efi")),
        "Loader mismatch",
    )
    require(
        all(
            absent(BOOT / p)
            for p in (
                "EFI/limine/limine.conf",
                "limine/limine.conf",
                "boot/limine.conf",
                "boot/limine/limine.conf",
            )
        ),
        "Ambiguous Limine config",
    )


def deploy(st, slot, image, original, baseline, signature, work):
    sha = digest(image)
    b2 = blake(image)
    proposed, entry = render_slot(baseline, slot, b2)
    target = slotfile(slot)
    rec = receipt(slot)
    require(
        shutil.disk_usage(BOOT).free > image.stat().st_size + 256 * 1024**2,
        "Insufficient ESP free space",
    )
    if slot in st["slots"]:
        verify_slot(st, slot)
    else:
        require(absent(target) and absent(rec), "Image or receipt already present")
    log = ROOT / "menu-before.conf"
    write(log, original, None if absent(log) else trusted(log).read_bytes())
    # Publish only to the non-selected slot. No menu switch until all checks pass.
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".kb30-", delete=False) as t:
        temp = Path(t.name)
        try:
            with image.open("rb") as f:
                shutil.copyfileobj(f, t)
            t.flush()
            os.fsync(t.fileno())
            require(digest(temp) == sha and blake(temp) == b2, "Invalid EFI copy")
            require(MENU.read_bytes() == original and absent(DB), "Menu or package state changed")
            os.replace(temp, target)
            syncdir(target.parent)
        finally:
            temp.unlink(missing_ok=True)
    write(rec, (sha + "\n").encode(), None if absent(rec) else trusted(rec).read_bytes())
    st["slots"][slot] = dict(sha=sha, b2=b2, entry=entry.decode(), inputs=signature)
    save(st)
    verify_slot(st, slot)
    require(strip_slot(proposed, st) == (baseline, slot), "Menu round trip failed")
    guard()
    write(MENU, proposed, original)
    require(MENU.read_bytes() == proposed, "Menu verification failed")
    st["last"] = slot
    save(st)
    print(
        "INSTALLED KeyBoot slot",
        slot.upper(),
        "as default. Original Omarchy follows. No reboot requested.",
    )


def identity(files):
    data = json.loads(files["binding"])
    return {k: data[k] for k in ("accounts", "mapper", "routes", "recovery", "uuid", "metadata")}


def create(files):
    require(absent(ROOT), "Already installed or partial installation. Check status.")
    st = dict(version=30, identity=identity(files), program={}, slots={}, last=None)
    with tempfile.TemporaryDirectory(dir=ROOT.parent, prefix=".kb-portable-") as name:
        d = Path(name)
        for f in PROGRAM:
            data = (HERE / f).read_bytes()
            write(d / f, data)
            st["program"][f] = digest(d / f)
        write(d / STATE.name, json.dumps(st).encode())
        d.rename(ROOT)
        syncdir(ROOT.parent)
    return st


def verify_program(st):
    for f in PROGRAM:
        require(digest(trusted(ROOT / f)) == st["program"][f], "Installed program changed: " + f)


def hook_order():
    names = set()
    for folder in ["/usr/share/libalpm/hooks", *read("pacman-conf", "HookDir").splitlines()]:
        names.update(p.stem for p in Path(folder).glob("*.hook"))
    require(
        "90-mkinitcpio-install" in names
        and all(
            x < PAC.stem
            for x in names
            if re.search("limine|mkinitcpio|sbctl|boot-splash|initcpio", x)
        ),
        "Review changed pacman hooks",
    )


def manage_hooks(enable):
    for p, data in [(PAC, HOOK_DATA), (UNIT, UNIT_DATA)]:
        if not absent(p):
            require(trusted(p).read_bytes() == data, "Unrecognized existing " + p.name)
    if enable:
        hook_order()
        if absent(UNIT):
            write(UNIT, UNIT_DATA, mode=0o644)
        read("systemctl", "daemon-reload")
        require(
            read("systemctl", "show", UNIT.name, "-p", "FragmentPath", "--value") == str(UNIT),
            "Unexpected refresh service",
        )
        if absent(PAC):
            write(PAC, HOOK_DATA, mode=0o644)
        print("ENABLED post-transaction checks. Check service logs after updates.")
    else:
        PAC.unlink(missing_ok=True)
        if not absent(UNIT):
            UNIT.unlink()
            read("systemctl", "daemon-reload")
        print("Automatic checks disabled.")


def uninstall(st):
    verify_program(st)
    for slot in st["slots"]:
        verify_slot(st, slot)
    known = set(PROGRAM) | {"menu-before.conf", "state.json"}
    require(
        all(p.name in known and p.is_file() and not p.is_symlink() for p in ROOT.iterdir()),
        "Unexpected install directory contents",
    )
    manage_hooks(False)
    with locked(LOCK):
        require(absent(DB), "Package transaction in progress")
        old = MENU.read_bytes()
        restored, slot = strip_slot(old, st)
        if slot:
            write(MENU, restored, old)
        require(MENU.read_bytes() == restored, "Stock menu restore incomplete")
        for k in st["slots"]:
            require(slotfile(k).name.encode() not in restored, "EFI image still referenced")
        for k in st["slots"]:
            slotfile(k).unlink()
            receipt(k).unlink()
        for p in ROOT.iterdir():
            p.unlink()
        ROOT.rmdir()
    print(
        "REMOVED KeyBoot portable preview. KeyLogin, Omarchy, LUKS enrollment preserved. Reboot normally."
    )


def confirmed(slot):
    d = Path("/run/keyboot-portable")
    require(
        slot and absent(d / "pending") and absent(d / "consumed"), "No completed portable claim"
    )
    elapsed = int(trusted(d / "accepted").read_text())
    require(
        0 <= elapsed < 30000000 and trusted(d / "claim.py").read_bytes() == claim_for(slot),
        "Boot the selected KeyBoot image first",
    )
    print(f"PASS boot handoff accepted in {elapsed/1000000:.3f}s for slot {slot.upper()}")


def claim_for(slot):
    return (
        (ROOT / "claim.py")
        .read_bytes()
        .replace(b"kb30a.efi", slotfile(slot).name.encode())
        .replace(b"keyboot-portablea.sha256", receipt(slot).name.encode())
    )


def adjust(files, slot):
    files = files.copy()
    files["claim.py"] = (
        files["claim.py"]
        .replace("kb30a.efi", slotfile(slot).name)
        .replace("keyboot-portablea.sha256", receipt(slot).name)
    )
    return files


def inspect_status(st, slot):
    print("Menu selection:", slot.upper() if slot else "Omarchy")
    print("Update hook present:", not absent(PAC), "| service file present:", not absent(UNIT))
    verify_program(st)
    for key in st["slots"]:
        verify_slot(st, key)
        print("PASS image and receipt", key.upper())
    if slot and Path("/run/keyboot-portable/accepted").exists():
        confirmed(slot)
    else:
        print("INFO no completed portable FIDO2 login detected this boot.")


def action(mode):
    global initial, release, extras, UKI
    if mode == "inventory":
        dev, uuid, mapper = target()
        data = metadata(dev)
        for fp, (tid, sid) in credentials(data).items():
            print("Token", tid, "slot", sid, "credential SHA256", fp)
        print(
            "Slots without token references",
            sorted(
                set(data["keyslots"])
                - {slot for t in data["tokens"].values() for slot in t["keyslots"]}
            ),
        )
        return
    if mode == "auto":
        require(HERE == ROOT, "Use the installed service for automatic checks")
        for _ in range(120):
            time.sleep(2)
            if absent(DB):
                break
    require(os.path.ismount(BOOT), "Expected /boot mount")
    UKI = discover(MENU.read_text(), BOOT)
    st = None if absent(ROOT) else load_state()
    if mode == "uninstall":
        require(st, "Not installed")
        return uninstall(st)
    if mode == "disable-updates":
        require(st, "Not installed")
        return manage_hooks(False)
    with locked(LOCK):
        guard()
        original = MENU.read_bytes()
        baseline, current = strip_slot(original, st or {"slots": {}})
        before = fingerprint()
    if mode == "status":
        if not st:
            print("Not installed. Stock menu verified.")
            return
        return inspect_status(st, current)
    if mode in ("install", "test"):
        require(
            absent(Path("/var/lib/keyboot-025")),
            "Existing legacy installation. Do not mix releases.",
        )
        require(not st, "Already installed. Use status or refresh.")
        for slot in ("a", "b"):
            require(
                absent(slotfile(slot)) and absent(receipt(slot)),
                "Pre-existing image or receipt. Review before installing.",
            )
        require(absent(PAC) and absent(UNIT), "Existing integration files")
    else:
        require(st and HERE == ROOT, "Run the installed copy from /var/lib/keyboot-portable")
        verify_program(st)
        if mode == "enable-updates":
            confirmed(current)
            verify_slot(st, current)
            return manage_hooks(True)
        if mode == "auto":
            require(
                trusted(PAC).read_bytes() == HOOK_DATA and trusted(UNIT).read_bytes() == UNIT_DATA,
                "Update integration changed",
            )
    require(shutil.disk_usage("/var/tmp").free >= 2**31, "Less than 2 GiB temporary space")
    hook_order()
    release = select_kernel(sections(UKI)[b".linux"])
    print("Running", os.uname().release, "| selected", release)
    initial = state()
    files = payload()
    embedded = sections(UKI)[b".cmdline"]
    menu_args = stock(baseline.decode())[2].encode()
    require(
        options(menu_args, initial[5], initial[1], initial[0], "Limine")
        == options(embedded, initial[5], initial[1], initial[0], "UKI"),
        "Limine and UKI root encryption options differ",
    )
    if st:
        compatible(st["identity"], identity(files))
    else:
        session(files)
        pid = read("systemctl", "show", "greetd.service", "-p", "MainPID", "--value")
        require(
            pid.isdecimal() and int(pid) > 1
            and b"/etc/keylogin-portable/config.toml" in Path("/proc", pid, "cmdline").read_bytes().split(b"\0")
            and Path("/proc", pid, "root/etc/pam.d/omarchy-login").read_bytes()
            == Path("/etc/keylogin-portable/omarchy-login").read_bytes(),
            "Live KeyLogin configuration differs",
        )
    signature = inputs(files)
    if st and current:
        verify_slot(st, current)
        if mode == "auto" and st["slots"][current]["inputs"] == signature:
            proposed, _ = render_slot(baseline, current, st["slots"][current]["b2"])
            if proposed == original:
                print("No image or menu change required.")
                return
    last = current or (st and st.get("last"))
    slot = "b" if last == "a" else "a"
    extras = adjust(files, slot)
    with tempfile.TemporaryDirectory(prefix="keyboot-", dir="/var/tmp") as name:
        work = Path(name)
        private_lab(extras)
        build(work)
        image = work / "keyboot-test.efi"
        proposed, entry = render_slot(baseline, slot, blake(image))
        require(
            strip_slot(proposed, {"slots": {slot: {"entry": entry.decode()}}}) == (baseline, slot),
            "Menu simulation failed",
        )
        print("PASS KeyBoot followed by original Omarchy, reversible insertion")
        require(
            not re.search(r"(?im)^\s*remember_last_entry\s*:\s*yes", baseline.decode()),
            "Unsafe menu selection",
        )
        require(state() == initial and inputs(payload()) == signature, "Build inputs changed")
        with locked(LOCK):
            guard()
            require(
                before == fingerprint() and MENU.read_bytes() == original,
                "Menu or UKI changed during build. Retry when idle.",
            )
            if mode == "test":
                require(
                    shutil.disk_usage(BOOT).free > image.stat().st_size + 256 * 1024**2,
                    "Insufficient boot partition capacity",
                )
                print("PASS install rehearsal. No boot files or update hooks installed.")
                return
            if not st:
                st = create(files)
            deploy(st, slot, image, original, baseline, signature, work)
    print("Verify the next boot with status. KeyLogin remains installed.")


def main():
    allowed = (
        "inventory",
        "test",
        "install",
        "status",
        "enable-updates",
        "disable-updates",
        "refresh",
        "auto",
        "uninstall",
    )
    require(sys.version_info >= (3, 11), "Python 3.11+ required")
    require(
        sys.platform == "linux"
        and os.geteuid() == 0
        and sys.flags.isolated
        and len(sys.argv) == 2
        and sys.argv[1] in allowed,
        "Use sudo /usr/bin/python3 -I keyboot.py " + "|".join(allowed),
    )
    os.umask(0o077)
    os.chdir("/")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with open(os.devnull, "rb") as null:
        os.dup2(null.fileno(), 0)
    print("KeyBoot portable preview |", sys.argv[1], flush=True)
    with locked(Path("/run/lock/keyboot-portable.lock"), 60):
        action(sys.argv[1])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as e:
        sys.exit("STOP " + str(e))
