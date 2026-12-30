"""KeyLogin portable preview. Persistent systemd override for Omarchy."""

from pathlib import Path
import tempfile, json, os, re, sys, stat, subprocess, tomllib, pwd, grp, shutil

BASE = Path(__file__).resolve().parent
RUN = Path("/run/keylogin-build")
SPLASH = Path("/usr/share/omarchy/default/splash")
PAM = Path("/etc/pam.d")
MAP = Path("/etc/fido2/fido2")
NATIVE = "greetd.service"


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=40).strip()


def system(*args):
    return cmd("/usr/bin/systemctl", *args)


def trusted(p):
    st = p.lstat()
    need(
        st.st_uid == 0
        and not st.st_mode & 0o022
        and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)),
        "Unsafe path: " + str(p),
    )


def policy(cfg):
    need(set(cfg) == {"admin", "user", "user_pin", "timeout_seconds"}, "Unexpected policy keys")
    a, u = cfg["admin"], cfg["user"]
    need(type(a) == type(u) == list and a, "Configure at least one administrator")
    need(
        type(cfg["user_pin"]) == bool
        and type(cfg["timeout_seconds"]) == int
        and 15 <= cfg["timeout_seconds"] <= 120,
        "Invalid policy",
    )
    need(
        all(
            isinstance(n, str)
            and n not in ("root", "greeter")
            and re.fullmatch("[a-z_][a-z0-9_-]{0,30}", n)
            for n in a + u
        ),
        "Invalid name",
    )
    need(len(a + u) == len(set(a + u)) <= 16, "Duplicate or too many accounts")
    return cfg


def render_pam(base, cfg):
    policy(cfg)
    # Keep Omarchy's native password, account, keyring and session lines intact.
    names = ":".join(cfg["admin"] + cfg["user"])
    guard = "pam_succeed_if.so quiet user in " + names
    rules = [
        "auth requisite " + guard,
        "auth requisite pam_securetty.so",
        "auth requisite pam_nologin.so",
        "auth requisite pam_shells.so",
        "auth requisite pam_faillock.so preauth silent deny=10 unlock_time=120",
        "auth required pam_env.so",
    ]
    for role in ("admin", "user"):
        if not cfg[role]:
            continue
        pin = role == "admin" or cfg["user_pin"]
        rules.append(
            "auth [success=ignore default=1] pam_succeed_if.so quiet user in " + ":".join(cfg[role])
        )
        rules.append(
            "auth [success=done default=ignore] pam_u2f.so authfile=/etc/fido2/fido2 cue userpresence=1 userverification=0 pinverification="
            + str(int(pin))
        )
    rules.append("account requisite " + guard)
    need(
        re.search(r"(?m)^auth\s+include\s+greetd\s*$", base)
        and re.search(r"(?m)^account\s+include\s+greetd\s*$", base)
        and re.search(r"(?m)^session\s+include\s+greetd\s*$", base),
        "Unexpected Omarchy PAM service",
    )
    return "#%PAM-1.0\n" + "\n".join(rules) + "\n" + base


def build():
    cfg = policy(tomllib.loads(Path("/etc/keylogin.toml").read_text()))
    trusted(Path("/etc/keylogin.toml"))
    for p in (
        MAP.parent,
        MAP,
        PAM,
        PAM / "omarchy-login",
        SPLASH,
        SPLASH / "greeter.lua",
        SPLASH / "greeter",
    ):
        trusted(p)
    need(
        not os.path.lexists("/etc/security/pam_u2f.conf"), "Unexpected global pam_u2f configuration"
    )
    accounts = cfg["admin"] + cfg["user"]
    local = Path("/etc/passwd").read_text().splitlines()
    need(len({pwd.getpwnam(n).pw_uid for n in accounts}) == len(accounts), "Duplicate UID")
    for name in accounts:
        u = pwd.getpwnam(name)
        need(
            any(row.startswith(name + ":") for row in local)
            and 1000 <= u.pw_uid < 60000
            and not u.pw_shell.endswith(("false", "nologin")),
            "Not a normal local account",
        )
        if name in cfg["user"]:
            groups = {grp.getgrgid(g).gr_name for g in os.getgrouplist(name, u.pw_gid)}
            need(
                not groups.intersection(
                    {"wheel", "admin", "sudo", "docker", "disk", "lxd", "incus-admin", "libvirt"}
                ),
                "Privileged user in standard group",
            )
    handles = set()
    mapped = set()
    for line in MAP.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        user, *records = line.strip().split(":")
        need(records and user not in mapped, "Ambiguous credential mapping")
        mapped.add(user)
        for record in records:
            key = record.split(",")[0]
            need(
                key not in ("", "*") and key not in handles and "," in record,
                "Unsupported or duplicate credential",
            )
            handles.add(key)
    need(set(accounts) <= mapped, "Every account needs a registered key")
    for exe in ("quickshell", "Hyprland", "greetd", "systemd-run", "loginctl"):
        need(shutil.which(exe), "Missing " + exe)
    for module in (
        "pam_u2f",
        "pam_securetty",
        "pam_shells",
        "pam_nologin",
        "pam_env",
        "pam_succeed_if",
        "pam_faillock",
    ):
        need(Path("/usr/lib/security/" + module + ".so").is_file(), "Missing " + module)
    native = tomllib.loads(Path("/etc/greetd/config.toml").read_text())
    need(
        native["terminal"]["vt"] == 1
        and native["general"]["service"] == "omarchy-login"
        and native["default_session"]["user"] == "greeter",
        "Unexpected greetd setup",
    )
    need(
        (SPLASH / "login-session").is_file() and (SPLASH / "ui/Logo.qml").is_file(),
        "Missing native session or logo",
    )
    lua = (SPLASH / "greeter.lua").read_text()
    launcher = (SPLASH / "greeter").read_text()

    def once(text, old, new):
        need(text.count(old) == 1, "Unexpected launcher change: " + old)
        return text.replace(old, new)

    launcher = once(launcher, str(SPLASH / "greeter.lua"), str(RUN / "greeter.lua"))
    lua = once(lua, str(SPLASH / "ui/greeter.qml"), str(RUN / "shell.qml"))
    lua = once(lua, "invisible = true", "invisible = false")
    config = f"""[terminal]
vt = 1
text_mode = false
[general]
service = "omarchy-login"
runfile = "{RUN}/greetd.run"
[default_session]
command = "{RUN}/greeter {accounts[0]}"
user = "greeter"
"""
    files = {f: (BASE / f).read_text() for f in ("shell.qml", "LoginView.qml", "LoginFlow.qml")}
    files.update(
        {
            "Roster.js": "var settings = " + json.dumps(cfg) + ";\n",
            "config.toml": config,
            "omarchy-login": render_pam((PAM / "omarchy-login").read_text(), cfg),
            "greeter": launcher,
            "greeter.lua": lua,
        }
    )
    need("initial_session" not in tomllib.loads(config), "Autologin detected")
    return files


def smoke(files):
    need(
        os.geteuid() != 0 and "GREETD_SOCK" not in os.environ,
        "Run check on your desktop without sudo",
    )
    with tempfile.TemporaryDirectory(prefix="keylogin-check-") as tmp:
        for name in ("LoginFlow.qml", "LoginView.qml", "Roster.js", "shell.qml"):
            content = files[name]
            if name == "shell.qml":
                content = content.replace("id: panel", "id: panel; visible: false")
                content = content.replace(
                    "id: main",
                    'id: main\n    Timer { running: true; interval: 450; onTriggered: { console.log("KL_CHECK_" + view.account); Qt.quit() } }',
                )
            (Path(tmp) / name).write_text(content)
        r = subprocess.run(
            ["/usr/bin/quickshell", "--path", tmp + "/shell.qml"],
            capture_output=True,
            text=True,
            timeout=12,
        )
        logs = r.stdout + r.stderr
        if (
            r.returncode
            or ("KL_CHECK_" + settings(files)["admin"][0]) not in logs
            or any(
                word in logs
                for word in (
                    "TypeError",
                    "ReferenceError",
                    "Cannot assign",
                    "Binding loop",
                    "is not a type",
                )
            )
        ):
            print(logs[-1800:])
            raise ValueError("Quickshell load check failed")
        print("Quickshell components loaded. No session requested.")


import hashlib

EXPECTED = {
    "LoginView.qml": "c0f3eec789d8acece60cc8c28e9536b4eddf7afb97899431f01f7194c296336c",
    "LoginFlow.qml": "ba56652a13bcd37595d5f661c98399d971e55066b85076f7984c74615d70101f",
    "shell.qml": "d59190672636ba4d602e2b672c21b53bbf240246bd7fc431acf1c1262b6b1eb9",
}
DEST = Path("/etc/keylogin-portable")
DROP = Path("/etc/systemd/system/greetd.service.d/90-keylogin-portable.conf")
EXEC = "/usr/bin/greetd -c /etc/keylogin-portable/config.toml"
BIND = "/etc/keylogin-portable/omarchy-login:/etc/pam.d/omarchy-login"
OVERRIDE = f"""# KeyLogin portable preview. Remove this drop-in to restore Omarchy.
[Service]
ExecStart=
ExecStart={EXEC}
BindReadOnlyPaths={BIND}
Environment=LC_ALL=C
"""


def require_root():
    need(
        os.geteuid() == 0 and sys.flags.isolated,
        "Use sudo /usr/bin/python3 -I for install or rollback",
    )


def protected(directory):
    for p in [*reversed(directory.parents), directory]:
        trusted(p)


def verify_bundle(files):
    for f, h in EXPECTED.items():
        need(hashlib.sha256(files[f].encode()).hexdigest() == h, "Unexpected UI component: " + f)
    settings(files)


def settings(files):
    return policy(
        json.loads(files["Roster.js"].removeprefix("var settings = ").removesuffix(";\n"))
    )


def relocate(files):
    out = files.copy()
    for name in ("greeter", "greeter.lua", "config.toml"):
        out[name] = out[name].replace(str(RUN) + "/", str(DEST) + "/")
    out["config.toml"] = out["config.toml"].replace(
        str(DEST) + "/greetd.run", "/run/keylogin-portable-greetd.run"
    )
    c = tomllib.loads(out["config.toml"])
    need(
        "initial_session" not in c
        and c["default_session"]["command"] == str(DEST) + "/greeter " + settings(files)["admin"][0]
        and c["general"]["service"] == "omarchy-login",
        "Unexpected greeter configuration",
    )
    return out


def prepare():
    need(
        not os.path.lexists("/etc/systemd/system/greetd.service.d/90-keylogin-07.conf"),
        "Existing legacy login override",
    )
    files = build()
    verify_bundle(files)
    need(
        not os.path.lexists(DROP) and not os.path.lexists(DEST),
        "Existing KeyLogin portable preview files. Use status first.",
    )
    protected(DROP.parent)
    for p in (Path("/etc/greetd/config.toml"), Path("/usr/bin/greetd")):
        trusted(p)
    start = system("show", NATIVE, "-p", "ExecStart", "--value")
    need(
        re.search(r"argv\[\]=(?:/usr/bin/)?greetd\s*;", start),
        "Unexpected greetd command. No changes.",
    )
    need(
        not system("show", NATIVE, "-p", "BindReadOnlyPaths", "--value"),
        "Existing greetd bind mounts. No changes.",
    )
    need(
        "greetd.service" == Path("/etc/systemd/system/display-manager.service").resolve().name,
        "greetd is not the selected login manager",
    )
    need(system("show", NATIVE, "-p", "ActiveState", "--value") == "active", "greetd is inactive")
    return relocate(files)


def sync_dir(p):
    fd = os.open(p, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(p, data, mode):
    with p.open("x") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())


def publish():
    with tempfile.TemporaryDirectory(dir=DROP.parent, prefix=".kl-") as tmp:
        staged = Path(tmp) / "override"
        write_new(staged, OVERRIDE, 0o644)
        os.link(staged, DROP)


def install(files):
    if os.path.lexists(DROP):
        raise FileExistsError(str(DROP))
    dest_created = published = False
    try:
        DEST.mkdir(mode=0o755)
        dest_created = True
        for f, content in files.items():
            write_new(DEST / f, content, 0o755 if f == "greeter" else 0o644)
        subprocess.run(["/bin/bash", "-n", str(DEST / "greeter")], check=True)
        sync_dir(DEST)
        sync_dir(DEST.parent)
        publish()
        published = True
        sync_dir(DROP.parent)
        system("daemon-reload")
        need(
            system("show", NATIVE, "-p", "LoadState", "--value") == "loaded",
            "greetd failed to load",
        )
        need(
            "argv[]=" + EXEC + " ;" in system("show", NATIVE, "-p", "ExecStart", "--value"),
            "Override not selected",
        )
        bind = system("show", NATIVE, "-p", "BindReadOnlyPaths", "--value")
        need(BIND in bind, "PAM mount not selected")
    except BaseException:
        if published:
            need(DROP.read_text() == OVERRIDE, "Unexpected override change. Review manually.")
            DROP.unlink()
            system("daemon-reload")
        if dest_created and not os.path.lexists(DROP):
            shutil.rmtree(DEST)
        raise
    print("Installed for next greetd start. Desktop unchanged. Save work and reboot normally.")


def rollback():
    protected(DROP.parent)
    trusted(DROP)
    need(DROP.read_text() == OVERRIDE, "Override modified. Review manually.")
    DROP.unlink()
    sync_dir(DROP.parent)
    system("daemon-reload")
    print(
        "Override removed. Original login settings resume on reboot. Files in /etc/keylogin-portable retained."
    )


def main():
    need(sys.version_info >= (3, 11), "Python 3.11+ required")
    os.environ["PATH"] = "/usr/bin:/bin"
    os.umask(0o022)
    action = sys.argv[1:]
    if action == ["status"]:
        print("Override on disk:", DROP.exists())
        print("Installed directory:", DEST.exists())
        print(
            "Manager configured for KeyLogin:",
            EXEC in system("show", NATIVE, "-p", "ExecStart", "--value"),
        )
        print("Native service:", system("show", NATIVE, "-p", "ActiveState", "--value"))
        print(
            "Original configuration contains autologin:",
            "initial_session" in tomllib.loads(Path("/etc/greetd/config.toml").read_text()),
        )
    elif action == ["check"]:
        files = prepare()
        smoke(files)
        print("PASS. No login changes made.")
    elif action == ["install"]:
        require_root()
        install(prepare())
    elif action == ["rollback"]:
        require_root()
        rollback()
    else:
        raise ValueError("Use check, status, install or rollback")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        sys.exit("Stopped: " + str(e))
