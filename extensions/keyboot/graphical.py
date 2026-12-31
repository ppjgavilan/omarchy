from pathlib import Path
import tempfile, subprocess, os, shutil

UI = Path("/usr/share/omarchy/default/splash/ui")


def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError("Splash source changed at " + old[:46])
    return s.replace(old, new)


LOGIC = r"""
  readonly property bool kb: requestCommand.length === 1 && requestCommand[0] === "/usr/bin/keyboot-entry"
  property string enrollmentHint: ""
  readonly property string accountHint: enrollmentHint.split(":")[0]
  property string route: "wait"
  property string hint: "Insert your security key"
  property bool busy: false
  property bool blocked: false
  property int remaining: 3
  property string stopReason: ""
  function stopPin(code) {
    blocked = true
    stopReason = code === 46 ? "Three attempts used. Press F2 for recovery." :
                 code === 47 ? "Key retries low. Press F2 for recovery." :
                 "Cannot check key retries. Press F2 for recovery."
    selectRoute("wait")
  }
  function failedEntry(code) {
    const wasPin = route === "pin"
    busy = false
    if (wasPin && (code === 46 || code === 47 || code === 48)) {
      stopPin(code)
      return
    }
    selectRoute("wait")
    if (!blocked) hint = wasPin ? "Unlock failed. Checking key…" : "Recovery failed. Press F2 to try again."
  }
  function selectRoute(next) {
    password.take()
    if (next !== "pin") enrollmentHint = ""
    route = next
    phase = next === "wait" ? "detect" : "password"
    hint = blocked ? stopReason : "Insert your security key"
    if (next === "wait") expiry.stop()
    else expiry.restart()
  }
  function cancelEntry() {
    if (kb && !busy && phase !== "progress") selectRoute("wait")
  }
  function recover() {
    if (kb && !busy && phase !== "progress" && route !== "recovery") selectRoute("recovery")
  }
  function detected(code) {
    if (!kb || busy || phase !== "detect" || blocked) return
    if (code === 46 || code === 47 || code === 48) { stopPin(code); return }
    if (code === 0 || code === 41 || code === 42) {
      remaining = code === 41 ? 2 : code === 42 ? 1 : 3
      selectRoute("pin")
    }
    else hint = code === 12 ? "Insert your security key" :
                code === 13 ? "Connect only one security key" :
                code === 14 ? "Key not recognized" : "Cannot verify key. F2 for recovery."
  }
  Timer {
    interval: 1100
    repeat: true
    running: root.kb && root.route === "pin" && root.phase === "password" && !root.busy
    onTriggered: if (!presence.running) presence.running = true
  }
  Process {
    id: presence
    command: ["/usr/bin/keyboot-entry", "present"]
    onExited: code => {
      if (code !== 0 && root.route === "pin" && !root.busy) root.cancelEntry()
    }
  }
  Timer {
    id: expiry
    interval: 45000
    onTriggered: root.cancelEntry()
  }
  Timer {
    interval: 1200
    repeat: true
    running: root.kb && root.phase === "detect" && !root.blocked && !root.busy
    onTriggered: if (!scanner.running) scanner.running = true
  }
  Process {
    id: scanner
    command: ["/usr/bin/keyboot-entry", "scan"]
    stdout: StdioCollector { id: detectedName }
    onExited: code => {
      root.enrollmentHint = detectedName.text.trim()
      if ((code === 0 || code === 41 || code === 42) && !/^[a-z_][a-z0-9_-]{0,30}:(?:[0-9]|[12][0-9]|3[01])$/.test(root.enrollmentHint)) {
        root.detected(14)
        return
      }
      root.detected(code)
    }
  }
"""
LABELS = r"""
  Text {
    visible: window.shell.kb
    anchors.horizontalCenter: parent.horizontalCenter
    y: field.y - 48
    font.family: mono.name
    font.pixelSize: 20
    font.bold: true
    color: window.shell.route === "recovery" ? "#ffc88b" : window.colors.foreground
    text: window.shell.phase === "progress" ?
          (window.shell.busy ? (window.shell.route === "pin" ? "Touch your security key" : "Unlocking disk…") : "Starting…") :
          window.shell.route === "recovery" ? "Administrator recovery · Disk passphrase" :
          window.shell.route === "pin" ? (window.shell.accountHint ? window.shell.accountHint + " · " : "") + "Security key PIN" : window.shell.hint
  }
  Text {
    visible: window.shell.kb && window.shell.phase !== "progress"
    anchors.horizontalCenter: parent.horizontalCenter
    y: field.y + field.height + 16
    font.family: mono.name
    font.pixelSize: 15
    color: window.colors.foreground
    text: window.shell.route === "recovery" ? "Unlocks the disk only. Sign in separately." :
          window.shell.route === "pin" ? (window.shell.remaining === 3 ? "Press Enter, then touch the key when it flashes." :
              window.shell.remaining === 2 ? "2 attempts left · Enter PIN again" : "1 attempt left · Enter PIN carefully") : "Your registered key selects your account."
  }
  Text {
    visible: window.shell.kb && window.shell.phase !== "progress"
    anchors.horizontalCenter: parent.horizontalCenter
    anchors.bottom: parent.bottom
    anchors.bottomMargin: 72
    font.family: mono.name
    font.pixelSize: 15
    color: window.colors.accent
    text: (window.shell.route === "recovery" ? "" : "F2  Recovery     ") +
          (field.visible ? "Enter  Submit     Tab  Show/hide     Esc  Cancel" : "Waiting for key")
  }
"""


def render(ui=UI):
    shell = (ui / "shell.qml").read_text()
    view = (ui / "Splash.qml").read_text()
    shell = once(
        shell,
        "  function submit() {",
        LOGIC
        + """
  function submit() {
    if (kb) {
      if (busy || phase !== "password" || submittedId === requestId || password.text.length === 0) return
      if (route !== "pin" && route !== "recovery") return
      if (route === "pin" && (blocked || !enrollmentHint || scanner.running || password.text.length < 4)) return
      expiry.stop()
      busy = true

    }""",
    )
    shell = once(
        shell,
        ".concat(requestCommand)",
        '.concat(requestCommand).concat(kb ? [route === "pin" ? "pin-" + enrollmentHint : route] : [])',
    )
    shell = once(
        shell,
        '      phase = "password"',
        '''      if (kb) selectRoute("wait")
      else phase = "password"''',
    )
    shell = once(
        shell,
        "      stdinEnabled = true",
        """      stdinEnabled = true
      root.busy = false
      pending = ""
      if (root.kb && exitCode !== 0) {
        fakeProgress.stop()
        root.failedEntry(exitCode)
        return
      }""",
    )
    view = once(view, "  Logo {", LABELS + "\n  Logo {")
    view = once(
        view,
        "    width: Math.min(810, parent.width - 80)",
        "    width: window.shell.kb ? Math.min(420, parent.width - 100) : Math.min(810, parent.width - 80)\n    anchors.verticalCenterOffset: window.shell.kb ? -100 : 0",
    )
    view = once(
        view,
        "y: logo.y + logo.height + 40",
        "y: logo.y + logo.height + (window.shell.kb ? 75 : 40)",
    )
    view = once(
        view,
        "      const action = window.password.actionForKey(",
        """      if (window.shell.kb && event.key === Qt.Key_F2) {
        if (!event.isAutoRepeat) window.shell.recover()
        return
      }
      if (window.shell.kb && event.isAutoRepeat && (event.key === Qt.Key_Return || event.key === Qt.Key_Enter)) return
      const action = window.password.actionForKey(""",
    )
    view = once(
        view,
        "        window.shell.dismiss()",
        "        if (window.shell.kb) window.shell.cancelEntry()\n        else window.shell.dismiss()",
    )
    return {"shell.qml": shell, "Splash.qml": view}


def smoke():
    if os.geteuid() == 0 or "GREETD_SOCK" in os.environ:
        raise ValueError("Use the ordinary desktop without sudo")
    files = render()
    with tempfile.TemporaryDirectory() as name:
        d = Path(name)
        for f in ("Password", "SplashColors", "Eye", "Logo", "Layouts", "Keyboard", "Lock"):
            shutil.copyfile(UI / (f + ".qml"), d / (f + ".qml"))
        shell = once(files["shell.qml"], "model: Quickshell.screens", "model: []")
        shell = once(shell, '"/run/omarchy-splash"', '"' + name + '"')
        shell = once(
            shell,
            'Component.onCompleted: readyFile.setText("1\\n")',
            """Timer {
          interval: 300
          running: true
          repeat: false
          onTriggered: {
            console.log("KB_PORTABLE_BEGIN")
            try {
              root.requestCommand = ["/usr/bin/keyboot-entry"]
              root.selectRoute("wait")
              if (!root.kb) throw Error("command binding")
              root.detected(14)
              if (root.phase !== "detect" || root.hint !== "Key not recognized") throw Error("unknown key")
              root.detected(0)
              if (root.route !== "pin" || root.phase !== "password") throw Error("pin")
              root.password.text = "dummy"
              root.cancelEntry()
              if (root.password.text || root.phase !== "detect") throw Error("cancel")
              root.recover()
              if (root.route !== "recovery") throw Error("recovery")
              root.cancelEntry()
              root.detected(0)
              for (let left = 2; left >= 1; --left) {
                root.password.text = "dummy"
                root.failedEntry(23)
                if (root.password.text || root.route !== "wait") throw Error("clear")
                root.detected(left === 2 ? 41 : 42)
                if (root.route !== "pin" || root.remaining !== left) throw Error("retry")
              }
              root.failedEntry(46)
              root.detected(0)
              if (!root.blocked || root.route !== "wait") throw Error("limit")
              root.recover()
              if (root.route !== "recovery") throw Error("F2 after limit")
              root.cancelEntry()
              root.detected(0)
              if (root.route !== "wait") throw Error("retry after cancel")
              console.log("KB_PORTABLE_OK")
            } catch (error) {
              console.error("KB_PORTABLE_FAIL " + String(error))
            } finally {
              quitCheck.start()
            }
          }
        }
        Timer {
          id: quitCheck
          interval: 200
          onTriggered: Qt.quit()
        }""",
        )
        shell = shell.replace("/usr/bin/keyboot-entry", "/usr/bin/false").replace(
            "/usr/lib/omarchy-splash/answer", "/usr/bin/false"
        )
        (d / "shell.qml").write_text(shell)
        (d / "Splash.qml").write_text(files["Splash.qml"])
        print("KeyBoot portable | Checking hidden Quickshell controller...", flush=True)
        run_check(d / "shell.qml")
        print("PASS Quickshell logic with synthetic events. No screen grab or credential entry.")


def run_check(path, timeout=12):
    # A descendant keeping an inherited pipe open must not block communicate().
    with tempfile.TemporaryFile() as output:
        p = subprocess.Popen(
            ["/usr/bin/quickshell", "--path", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        expired = False
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            expired = True
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        output.seek(0)
        logs = output.read().decode("utf-8", "replace")
    errors = (
        "KB_PORTABLE_FAIL",
        "ReferenceError",
        "TypeError",
        "Cannot assign",
        "is not a type",
        "Binding loop",
        "SyntaxError",
    )
    if expired or p.returncode or "KB_PORTABLE_OK" not in logs or any(x in logs for x in errors):
        status = f"timeout after {timeout}s" if expired else f"exit {p.returncode}"
        step = "before QML timer" if "KB_PORTABLE_BEGIN" not in logs else "during test or shutdown"
        raise ValueError(
            f"Quickshell {status} ({step}). Diagnostic output follows.\n"
            + (logs[-3000:].strip() or "[no output]")
        )
