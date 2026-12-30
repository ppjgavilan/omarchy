import QtQuick 2.15

Item {
    id: win
    required property var settings
    required property var session
    readonly property var users: settings.user
    readonly property var admins: settings.admin
    property int selected: 0
    readonly property bool isAdmin: selected < admins.length
    readonly property string account: admins.concat(users)[selected] || ""
    property string stage: "ready"
    readonly property bool entering: stage === "pin" || stage === "password"
    readonly property bool waiting: stage === "waiting" || entering
    readonly property color accent: "#90baff"
    readonly property color muted: "#b2bfd6"
    readonly property string nextAction: entering ? "Submit" : stage === "ready" ? "Sign in" : "Please wait"
    property int seconds: settings.timeout_seconds
    Timer { interval: 1000; running: win.waiting; repeat: true; onTriggered: win.seconds = Math.max(0,win.seconds-1) }
    function choose(i) {
        if (stage === "ready" && i >= 0 && i < admins.length+users.length) selected=i
    }
    function ask(kind) {
        pinBox.clear()
        stage=kind
        pinBox.forceActiveFocus()
    }
    function reset(outcome) {
        pinBox.clear()
        seconds=settings.timeout_seconds
        stage=outcome
        body.forceActiveFocus()
    }
    function cancel() {
        if (waiting) session.stop("cancelled")
    }
    function advance() {
        if (stage === "ready" && session.inactive && session.transport.available) {
            stage = "waiting"
            if (!session.begin(account,isAdmin || settings.user_pin,true)) reset("error")
        } else if (entering && pinBox.text.length) {
            const kind=stage
            stage="waiting"
            body.forceActiveFocus()
            if (!session.answer(kind,pinBox.text)) session.stop("blocked")
            pinBox.clear()
        }
    }
    component Label: Text {
        color: "#edf2ff"; font.pixelSize: 15; textFormat: Text.PlainText
    }
    component Action: Rectangle {
        property string label
        property bool highlight: false
        signal activated()
        width: 225; height: 44; radius: 7
        color: highlight ? win.accent : hit.containsMouse ? "#374662" : "#232d41"
        border.color: highlight ? win.accent : "#46536d"
        Label {
            anchors.centerIn: parent
            color: parent.highlight ? "#101621" : "#eef2fc"
            text: parent.label; font.bold: parent.highlight
        }
        MouseArea { id: hit; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: parent.activated() }
    }
    component GroupCard: Rectangle {
        id: card
        property bool admin
        readonly property bool active: admin === win.isAdmin
        width: 307; height: 158; radius: 12
        color: "#1a2131"; border.color: active ? win.accent : "#364158"
        Label { x: 16; y: 14; text: card.admin ? "Admin" : "User"; font.bold: true; font.pixelSize: 18 }
        Label { anchors.right: parent.right; anchors.rightMargin: 16; y: 17; color: win.muted; text: (card.admin || win.settings.user_pin) ? "PIN + touch" : "Touch only"; font.pixelSize: 14 }
        Label {
            visible: !card.admin && win.users.length === 0
            x: 16; y: 65; color: win.muted; text: "No standard accounts"
        }
        ListView {
            x: 10; y: 48; width: parent.width-20; height: 98; spacing: 6; clip: true
            model: card.admin ? win.admins : win.users
            currentIndex: card.active ? (card.admin ? win.selected : win.selected-win.admins.length) : -1
            highlightMoveDuration: 0
            delegate: Rectangle {
                width: ListView.view.width; height: 46; radius: 7
                readonly property bool chosen: ListView.isCurrentItem
                color: chosen ? "#29456a" : hover.containsMouse ? "#303d54" : "#222b3c"
                Rectangle {
                    x: 13; anchors.verticalCenter: parent.verticalCenter
                    width: 16; height: 16; radius: 8; color: "transparent"
                    border.color: parent.chosen ? win.accent : "#8998b4"
                    Rectangle { anchors.centerIn: parent; width: 8; height: 8; radius: 4; color: win.accent; visible: parent.parent.chosen }
                }
                Label { x: 42; anchors.verticalCenter: parent.verticalCenter; text: modelData; font.bold: parent.chosen }
                MouseArea {
                    id: hover; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
                    onClicked: win.choose(card.admin ? index : index+win.admins.length)
                }
            }
        }
    }
    Item {
        id: body; anchors.fill: parent; focus: true
        Keys.onPressed: event => {
            event.accepted = true
            if (event.isAutoRepeat) return
            switch(event.key) {
            case Qt.Key_Escape: win.cancel(); break
            case Qt.Key_F2: win.choose((win.selected+1) % (win.users.length+win.admins.length)); break



            case Qt.Key_Enter:
            case Qt.Key_Return: win.advance(); break
            }
        }
        Label { anchors.horizontalCenter: parent.horizontalCenter; y: 16; text:"KEYLOGIN   /   Security key login"; font.pixelSize: 14; color:"#f0c684" }
        Column {
            anchors.horizontalCenter: parent.horizontalCenter
            y: 42 + (win.height-660)/2
            spacing: 14
            Item {
                width: 630; height: 60
                Loader { id: logo; anchors.centerIn: parent; width: 245; height: 57; source: "file:///usr/share/omarchy/default/splash/ui/Logo.qml"; onLoaded: item.color = win.accent }
                Label { anchors.centerIn: parent; visible: logo.status !== Loader.Ready; text: "KeyLogin"; font.pixelSize: 34; color: win.accent }
            }
            Label { anchors.horizontalCenter: parent.horizontalCenter; text: "Select an account"; font.pixelSize: 21; font.bold: true }
            Row { spacing: 16; GroupCard { admin: true } GroupCard { admin: false } }
            Label {
                anchors.horizontalCenter: parent.horizontalCenter
                color: win.waiting || win.stage === "ready" ? "#edf3ff" : "#ff938a"
                font.pixelSize: 18
                text: win.account + "   ·   " + ({ready:"Insert your key or unplug it for password login",
                    password:"Enter your Linux account password",pin:"Enter your FIDO2 PIN",
                    waiting:"Touch the key if it flashes",denied:"Sign-in denied",blocked:"Unexpected prompt. Stopped.",
                    error:"Login service error",timeout:"Time expired",cancelled:"Cancelled"})[win.stage]
            }
            Rectangle {
                visible: win.entering; width: 300; height: 40; radius: 6
                anchors.horizontalCenter: parent.horizontalCenter
                color: "#232d41"; border.color: win.accent
                TextInput {
                    id: pinBox
                    anchors.fill: parent; anchors.margins: 8
                    color: "white"; echoMode: TextInput.Password; maximumLength: 1024
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhHiddenText
                    horizontalAlignment: TextInput.AlignHCenter; verticalAlignment: TextInput.AlignVCenter
                    Keys.onPressed: event => {
                        if ([Qt.Key_Return,Qt.Key_Enter,Qt.Key_F2,Qt.Key_Escape].indexOf(event.key)<0) { event.accepted=false; return }
                        event.accepted=true
                        if (event.isAutoRepeat) return
                        if (event.key===Qt.Key_F2) win.choose((win.selected+1)%(win.users.length+win.admins.length))
                        else if (event.key===Qt.Key_Return || event.key===Qt.Key_Enter) win.advance()
                        else win.cancel()
                    }
                }
            }
            Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: 12
                Action { highlight: true; label: win.nextAction; onActivated: win.advance() }
                Action { visible: win.waiting; label: "Cancel"; onActivated: win.cancel() }
            }
            Label { anchors.horizontalCenter: parent.horizontalCenter; color: win.muted; font.pixelSize: 14
                text: win.waiting ? win.seconds + " seconds remaining" : win.stage !== "ready" || !session.inactive || !session.transport.available ? "Waiting for greetd. If stuck, use Ctrl+Alt+F3 to recover." : "For password login, remove the key before selecting Sign in." }
        }
        Rectangle {
            width: parent.width; height: 124; anchors.bottom: parent.bottom; color: "#1a2130"
            Rectangle { width: parent.width; height: 1; color: "#33405a" }
            Label { x: grid.x; y: 12; text: "KEYBOARD CONTROLS"; font.pixelSize: 12; font.letterSpacing: 1.5; color: win.muted }
            Grid {
                id: grid; columns: 3; anchors.horizontalCenter: parent.horizontalCenter; y: 38; rowSpacing: 10
                Repeater {
                    model: [["F2","Next before sign-in"],["Enter",win.nextAction],["Esc","Cancel attempt"],
                            ["Key","Touch when flashing"],["PIN","Security key only"],["Ctrl+Alt+F3","Recovery console"]]
                    Row {
                        width: Math.min(256,(win.width-36)/3); spacing: 9
                        Rectangle {
                            width: modelData[0].length > 6 ? 92 : 51; height: 30; radius: 5; color: "#283449"; border.color: "#495977"
                            Label { anchors.centerIn: parent; text: modelData[0]; font.pixelSize: 14; font.bold: true; color: win.accent }
                        }
                        Label { anchors.verticalCenter: parent.verticalCenter; text: modelData[1]; font.pixelSize: 14 }
                    }
                }
            }
        }
    }
}