import QtQuick 2.15

// Reuse only after the backend has returned to its inactive state.
QtObject {
    id: flow
    property var transport
    property string phase: "idle"
    property string identity: ""
    property bool requirePin: true
    property bool allowPassword: false
    property bool pinSent: false
    property bool passwordSent: false
    property int timeoutMs: 30000
    property bool inactive: false
    signal resetReady()
    property Timer settle: Timer {
        interval: 600
        running: flow.phase === "done" && flow.inactive && flow.transport.available
        onTriggered: {
            if (flow.phase !== "done" || !flow.inactive || !flow.transport.available) return
            flow.identity = ""
            flow.pinSent = false
            flow.passwordSent = false
            flow.requirePin = true
            flow.allowPassword = false
            flow.phase = "idle"
            flow.resetReady()
        }
    }
    signal prompt(string kind)
    signal ended(string status)
    property Timer deadline: Timer {
        interval: flow.timeoutMs
        onTriggered: flow.stop("timeout")
    }
    function begin(name, pin, password) {
        if (phase !== "idle" || !inactive || !/^[a-z_][a-z0-9_-]*$/.test(name) || !transport.available) return false
        identity = name
        requirePin = pin
        allowPassword = password
        phase = "waiting"
        deadline.start()
        transport.createSession(identity)
        return true
    }
    function terminal(status) {
        if (phase === "done" || phase === "idle" || phase === "launched") return
        phase = status === "launched" ? "launched" : "done"
        deadline.stop()
        ended(status)
    }
    function stop(status) {
        if (phase === "launched" || phase === "done" || phase === "launching" || phase === "idle") return
        phase = "done"
        deadline.stop()
        transport.cancelSession()
        ended(status)
    }
    function answer(kind, value) {
        if ((kind !== "pin" && kind !== "password") || phase !== kind || !value.length) return false
        if (kind === "pin") pinSent = true
        else passwordSent = true
        phase = "waiting"
        transport.respond(value)
        return true
    }
    function message(text, error, requiredReply, echo) {
        if (phase === "done" || phase === "idle" || phase === "launched") return
        if (phase !== "waiting" || error || (requiredReply && echo)) { stop("blocked"); return }
        if (!requiredReply) return
        if (requirePin && !pinSent && !passwordSent && /\bpin\b/i.test(text) && !/password/i.test(text)) {
            phase = "pin"
        } else if (allowPassword && !passwordSent && !pinSent && /^\s*password\s*:\s*$/i.test(text)) {
            phase = "password"
        } else { stop("blocked"); return }
        prompt(phase)
    }
    function ready() {
        if (phase !== "waiting" || transport.user !== identity ||
            (requirePin && !pinSent && !(allowPassword && passwordSent))) {
            stop("blocked")
            return
        }
        deadline.stop()
        phase = "launching"
        transport.launch(["/usr/share/omarchy/default/splash/login-session"], [], true)
    }
    property Connections listener: Connections {
        target: flow.transport
        function onAuthMessage(message, error, responseRequired, echoResponse) {
            flow.message(message, error, responseRequired, echoResponse)
        }
        function onAuthFailure(message) { flow.terminal("denied") }
        function onError(error) { flow.terminal("error") }
        function onReadyToLaunch() { flow.ready() }
        function onLaunched() { flow.terminal("launched") }
    }
}
