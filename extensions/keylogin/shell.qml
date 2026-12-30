import QtQuick
import Quickshell
import Quickshell.Wayland
import Quickshell.Services.Greetd
import "Roster.js" as Roster
ShellRoot {
    id: main
    LoginFlow {
        id: flow
        transport: Greetd
        inactive: Greetd.state === GreetdState.Inactive
        onResetReady: view.reset("ready")
        timeoutMs: Roster.settings.timeout_seconds * 1000
        onPrompt: kind => view.ask(kind)
        onEnded: status => {
            if (status !== "launched") {
                view.reset(status)

            }
        }
    }

    PanelWindow {
        id: panel
        anchors { top: true; bottom: true; left: true; right: true }
        color: "#121620"
        exclusionMode: ExclusionMode.Ignore
        WlrLayershell.layer: WlrLayer.Overlay
        WlrLayershell.namespace: "omarchy-splash"
        WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive
        LoginView {
            id: view
            width: 900; height: 680
            anchors.centerIn: parent
            scale: Math.min(1, parent.width/width, parent.height/height)
            settings: Roster.settings
            session: flow
        }
    }
}
