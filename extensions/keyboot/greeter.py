"""Unprivileged handoff greeter. Never collects credentials or chooses an account."""

import json, os, socket, struct, time
from pathlib import Path

BASE = Path("/run/keyboot-portable")


def exact(s, n, end):
    data = bytearray()
    while len(data) < n:
        s.settimeout(max(0.001, end - time.monotonic()))
        chunk = s.recv(n - len(data))
        if not chunk or time.monotonic() > end:
            raise OSError()
        data.extend(chunk)
    return data


def exchange(s, end, kind, **args):
    raw = json.dumps(dict(type=kind, **args)).encode()
    s.settimeout(max(0.001, end - time.monotonic()))
    s.sendall(struct.pack("=I", len(raw)) + raw)
    n = struct.unpack("=I", exact(s, 4, end))[0]
    if not 0 < n <= 65536:
        raise ValueError()
    return json.loads(exact(s, n, end))


def attempt(s):
    end = time.monotonic() + 10
    sent = False
    try:
        msg = exchange(s, end, "create_session", username=(BASE / "account").read_text().strip())
        for _ in range(8):
            if msg.get("type") != "auth_message" or msg.get("auth_message_type") != "info":
                break
            msg = exchange(s, end, "post_auth_message_response", response=None)
        if msg.get("type") != "success" or not (BASE / "accepted").is_file():
            return False
        sent = True
        reply = exchange(
            s, end, "start_session", cmd=["/usr/share/omarchy/default/splash/login-session"], env=[]
        )
        return reply.get("type") == "success"
    finally:
        if not sent:
            try:
                exchange(s, time.monotonic() + 1, "cancel_session")
            except Exception:
                pass


def main():
    if (BASE / "pending").is_file():
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(2)
                s.connect(os.environ["GREETD_SOCK"])
                if attempt(s):
                    return
        except Exception:
            pass
        # If PAM never reached the claim, do not expose the ordinary greeter
        # while an unclaimed boot authorization can still be valid.
        until = time.monotonic() + 30
        while (BASE / "pending").exists() and time.monotonic() < until:
            time.sleep(0.25)
    os.execv(
        "/etc/keylogin-portable/greeter",
        ["/etc/keylogin-portable/greeter", (BASE / "fallback").read_text().strip()],
    )


if __name__ == "__main__":
    main()
