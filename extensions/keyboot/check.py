"""Private mock tests. Does not connect to greetd or authenticate a real account."""

import subprocess, runpy, tempfile, os, socket, json, struct, threading, sys
from pathlib import Path
from unittest.mock import patch

here = Path(__file__).resolve().parent


def load(name):
    return runpy.run_path(str(here / name))


def check(v):
    if not v:
        raise RuntimeError("Test failed")


def deny(f):
    try:
        f()
    except (ValueError, FileNotFoundError):
        return
    raise RuntimeError("Expected denial")


g = load("greeter.py")["attempt"]
c = load("claim.py")["claim"]
cg = c.__globals__
k = load("keyboot.py")


def guard_test():
    pam = (
        "#%PAM-1.0\n"
        + """auth requisite pam_succeed_if.so quiet user in alice
auth requisite pam_securetty.so
auth requisite pam_nologin.so
auth requisite pam_shells.so
auth requisite pam_faillock.so preauth silent deny=10 unlock_time=120
auth required pam_env.so
auth required pam_deny.so
account requisite pam_succeed_if.so quiet user in alice
account include greetd
session include greetd
"""
    )
    cfg = """[terminal]
vt=1
[default_session]
user="greeter"
command="/etc/keylogin-portable/greeter alice"
[general]
service="omarchy-login"
"""
    new, config = k["render"](pam, cfg, ["alice"])
    check(
        "greeter.py" in config
        and new.replace(next(line for line in new.splitlines(True) if "pam_exec.so" in line), "")
        == pam
    )
    deny(lambda: k["render"](pam.replace("pam_shells", "bad"), cfg, ["alice"]))
    deny(lambda: k["render"](pam, cfg + "\n[initial_session]\n", ["alice"]))
    print("PASS PAM guards, account and session preservation, unexpected config denied")


def protocol(d, kind, accept, expected):
    a, b = socket.socketpair()
    with a, b:
        b.settimeout(3)
        (d / "accepted").unlink(missing_ok=True)
        if accept:
            (d / "accepted").touch()
        result = []

        def client():
            result.append(g(a))

        t = threading.Thread(target=client, daemon=True)
        t.start()

        def message(reply):
            n = int.from_bytes(b.recv(4), sys.byteorder)
            req = json.loads(b.recv(n))
            raw = json.dumps(reply).encode()
            b.sendall(struct.pack("=I", len(raw)) + raw)
            return req

        check(
            message(dict(type=kind, auth_message_type="secret"))
            == dict(type="create_session", username="alice")
        )
        req = message(dict(type="success"))
        if expected:
            check(
                req
                == dict(
                    type="start_session",
                    cmd=["/usr/share/omarchy/default/splash/login-session"],
                    env=[],
                )
            )
        else:
            check(req == dict(type="cancel_session"))
        t.join(3)
        check(result == [expected])


def test(d):
    guard_test()
    (d / "account").write_text("alice\n")
    g.__globals__["BASE"] = d
    for args in [
        ("success", True, True),
        ("success", False, False),
        ("auth_message", True, False),
        ("error", True, False),
    ]:
        protocol(d, *args)
    (d / "accepted").unlink(missing_ok=True)
    print("PASS mock greetd launch, missing authorization, unwanted PIN prompt and denial")
    boot = "fixture"
    ctx = dict(PAM_USER="alice", PAM_TYPE="auth", PAM_SERVICE="omarchy-login")
    stamp = 1000000
    raw = "fido-v1 fixture alice 1000000 6"
    validate = cg["validate"]

    def validate_case(line=raw, now=stamp, **kw):
        return validate(
            line,
            {"accounts": {"alice": 1100}, "routes": [[6, 7, "alice", "fp"]]},
            boot,
            ctx | kw,
            now,
        )

    check(validate_case(now=30999999) == stamp)
    for line in [
        raw.replace("fixture", "other"),
        raw.replace("fido-v1", "passphrase"),
        raw.replace("alice", "root"),
    ]:
        deny(lambda: validate_case(line))
    for kw in [
        dict(now=31000000),
        dict(now=1),
        dict(PAM_RHOST="remote"),
        dict(PAM_USER="root"),
        dict(PAM_SERVICE="sudo"),
        dict(PAM_TYPE="account"),
    ]:
        deny(lambda: validate_case(**kw))
    print("PASS wrong user, boot, recovery, remote, service, phase and expiry rejected")
    # No access to system credentials. Supply only synthetic data and fake system checks.
    cg.update(BASE=d, clock=lambda: stamp + 1, verify=lambda b: None)
    (d / "binding").write_text('{"accounts":{"alice":1100},"routes":[[6,7,"alice","fp"]]}')
    (d / "pending").write_text(raw)

    def fakepath(p):
        check(p == "/proc/sys/kernel/random/boot_id")
        return d / "boot"

    (d / "boot").write_text(boot)
    cg["Path"] = fakepath
    owner = os.getuid()
    with (
        patch.dict(os.environ, ctx, clear=True),
        patch("os.getuid", return_value=0),
        patch("os.geteuid", return_value=0),
        patch.object(Path, "lstat", autospec=True) as mock_stat,
    ):
        import types

        def owned(p):
            s = os.lstat(p)
            check(s.st_uid == owner)
            return types.SimpleNamespace(st_mode=s.st_mode, st_nlink=s.st_nlink, st_uid=0)

        mock_stat.side_effect = owned
        c()
        deny(c)
        check((d / "accepted").read_text().strip() == "1" and not (d / "pending").exists())
        (d / "pending").write_text(raw.replace("fixture", "other"))
        deny(c)
        check(not (d / "pending").exists())
    print("PASS synthetic claim, replay denial and failed claim consumed")


def route_test():
    require = k["require"]
    bridge = (here / "bridge.c").read_text()
    require(
        bridge.index("!same_route(selected,argv[3])")
        < bridge.index("fread(secret")
        < bridge.index("crypt_activate_by_token_pin("),
        "Order of PIN checks changed",
    )
    require('"${1#pin-}"' in (here / "entry.sh").read_text(), "Route not forwarded")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        f = d / "route.c"
        f.write_text(
            """#include <stdio.h>
#include <string.h>
struct route { int token,slot; const char *account; unsigned char expected[32]; };
"""
            + bridge[bridge.index("static int route_tag(") : bridge.index("int main(")]
            + """
int main(void){
    struct route a={0,1,"alice",{0}}, b={1,2,"alice",{0}}, c={2,3,"bob",{0}};
    char scan[64];
    if(!route_tag(&a,scan,sizeof scan)||!same_route(&a,scan)) return 1;
    if(same_route(&b,scan)||same_route(&c,scan)) return 2;
    if(!route_tag(&b,scan,sizeof scan)||!same_route(&b,scan)||same_route(&a,scan)) return 3;
    if(!route_tag(&c,scan,sizeof scan)||!same_route(&c,scan)||same_route(&a,scan)) return 4;
    if(same_route(&a,"alice")||same_route(&a,"alice:00")||same_route(&a,"bob:0")||same_route(&a,NULL)) return 5;
    return 0;
}
"""
        )
        subprocess.run(["/usr/bin/cc", "-Wall", "-Werror", f, "-o", d / "route"], check=True)
        subprocess.run([d / "route"], check=True)
    print("PASS enrollment comparison including same-account key swaps")


if __name__ == "__main__":
    route_test()
    os.umask(0o077)
    load("rehearsal_test.py")["run"]()
    with tempfile.TemporaryDirectory() as name:
        test(Path(name))

    with tempfile.TemporaryDirectory() as work:
        exe = Path(work) / "retry-test"
        subprocess.run(
            ["/usr/bin/cc", "-Wall", "-O2", here / "retry-test.c", "-o", exe], check=True
        )
        subprocess.run([exe, work], check=True)
    if sys.platform == "linux":
        try:
            load("graphical.py")["smoke"]()
        except (OSError, ValueError) as e:
            sys.exit("STOP " + str(e))
    print("PASS isolated checks. No system PAM, disk unlock or real session tested.")
