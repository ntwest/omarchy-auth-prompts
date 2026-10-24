// Separate root-approval panel. Only the seat controller may claim broker verification; this
// shell validates presentation and request lifecycle, then returns input over its private FIFO.
import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import qs.Commons as Commons
import "PrivilegeModel.js" as PrivilegeModel
import "TransportModel.js" as TransportModel

Item {
    id: root
    property var shell: null
    property var manifest: null
    property var activeState: null
    property var displayCard: ({})
    readonly property bool opened: activeState !== null

    IpcHandler {
        target: "privilege-seat"
        function status(): string {
            return JSON.stringify(PrivilegeModel.CAPABILITY)
        }
    }

    function open(payloadJson) {
        var envelope
        try {
            envelope = JSON.parse(payloadJson)
        } catch (e) {
            console.warn("ntw.privilege-seat: malformed request envelope")
            return
        }
        var result = TransportModel.transition(activeState, envelope, Date.now(), PrivilegeModel.validate)
        if (result.effect === "none") {
            console.warn("ntw.privilege-seat: refused invalid or stale request")
            return
        }
        if (result.effect === "close") {
            activeState = null
            displayCard = ({})
            hidePanel()
            return
        }
        activeState = result.state
        displayCard = result.state.card
        Qt.callLater(function() { if (root.opened) card.focusInput() })
    }

    // The shell host can tear a plugin down without a request token. Treat that as cancellation.
    function close() {
        if (activeState) sendCancel(activeState)
        activeState = null
        displayCard = ({})
    }

    function hidePanel() {
        if (shell && typeof shell.hide === "function")
            shell.hide((manifest && manifest.id) || "ntw.privilege-seat")
    }

    function dismiss() {
        close()
        hidePanel()
    }

    function sendCancel(state) {
        var message = TransportModel.cancelMessage(state)
        if (message) writeReply(state.reply, message)
    }

    function writeReply(path, message) {
        if (!path || !message) return
        var writer = replyProcess.createObject(root, {replyPath: path, message: message})
        if (writer) writer.running = true
    }

    function submitPin(pin) {
        var result = TransportModel.submit(activeState, pin, Date.now())
        if (result.effect === "expired") {
            dismiss()
            return
        }
        if (result.effect !== "approve") return
        activeState = result.state
        writeReply(result.state.reply, result.message)
        // The target still decides the result. This local phase only removes the editable field.
        displayCard = Object.assign({}, result.state.card, {phase: "touch"})
        Qt.callLater(function() { if (root.opened) card.focusInput() })
    }

    Component {
        id: replyProcess
        Process {
            property string replyPath: ""
            property string message: ""
            command: ["/usr/bin/timeout", "5", "/usr/bin/sh", "-c",
                "[ -p \"$1\" ] && [ -O \"$1\" ] && /usr/bin/dd of=\"$1\" conv=nocreat status=none",
                "sh", replyPath]
            stdinEnabled: true
            onStarted: {
                write(message)
                message = ""
                stdinEnabled = false
            }
            onExited: destroy()
        }
    }

    Timer {
        interval: 1000
        repeat: true
        running: root.opened
        onTriggered: {
            if (!root.activeState) return
            var remaining = root.activeState.deadlineEpochMs - Date.now()
            if (remaining <= 0) {
                root.dismiss()
                return
            }
            root.displayCard = Object.assign({}, root.displayCard,
                {expiresInSeconds: Math.min(600, Math.ceil(remaining / 1000))})
        }
    }

    PanelWindow {
        id: panel
        visible: root.opened
        anchors { top: true; bottom: true; left: true; right: true }
        color: "transparent"
        WlrLayershell.namespace: "omarchy-privilege-seat"
        WlrLayershell.layer: WlrLayer.Overlay
        WlrLayershell.keyboardFocus: WlrKeyboardFocus.Exclusive
        exclusionMode: ExclusionMode.Ignore

        Rectangle {
            anchors.fill: parent
            color: Commons.Color.polkit.scrim
            MouseArea {
                anchors.fill: parent
                onClicked: card.focusInput()
            }
        }

        PrivilegeCard {
            id: card
            anchors.centerIn: parent
            width: Math.min(Commons.Style.space(540), panel.width - Commons.Style.space(28))
            height: Math.min(implicitHeight, panel.height - Commons.Style.space(28))
            payload: root.displayCard
            onApproveRequested: function(pin) { root.submitPin(pin) }
            onCancelRequested: root.dismiss()
        }
    }
}
