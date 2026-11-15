// Separate root-approval panel. Raw IPC requests pass through the fixed installed verifier
// before any card state is accepted. Input remains disabled until the full root path is ready.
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
    property var pendingVerification: null
    property var displayCard: ({})
    readonly property bool opened: activeState !== null

    IpcHandler {
        target: "privilege-seat"
        function status(): string {
            return JSON.stringify(PrivilegeModel.CAPABILITY)
        }
    }

    function closeFromRaw(payloadJson) {
        var result = TransportModel.closeFromRaw(payloadJson, activeState)
        if (result.effect !== "close") return false
        expiryTimeout.stop()
        activeState = null
        displayCard = ({})
        hidePanel()
        return true
    }

    function open(payloadJson) {
        if (closeFromRaw(payloadJson)) return
        if (!TransportModel.prepareVerification(payloadJson, activeState,
                pendingVerification, PrivilegeModel.CAPABILITY.ready)) {
            // Diagnostics name the refusing condition only, never request contents.
            console.warn("ntw.privilege-seat: open refused active=" + (activeState !== null) +
                " pending=" + (pendingVerification !== null) +
                " length=" + (typeof payloadJson === "string" ? payloadJson.length : -1))
            return
        }
        var verifier = verifierProcess.createObject(root, {rawEnvelope: payloadJson})
        if (!verifier) {
            console.warn("ntw.privilege-seat: verifier process could not be created")
            return
        }
        pendingVerification = verifier
        verificationTimeout.restart()
        verifier.running = true
    }

    function acceptVerified(output, exitCode, exitStatus) {
        var result = TransportModel.fromVerifiedProcess(output, exitCode, exitStatus,
            activeState, Date.now(), PrivilegeModel.validate, PrivilegeModel.CAPABILITY.ready)
        if (result.effect !== "open") {
            console.warn("ntw.privilege-seat: verified card refused exit=" + exitCode +
                " status=" + exitStatus + " output=" +
                (typeof output === "string" ? output.length : -1) +
                " active=" + (activeState !== null))
            return
        }
        console.warn("ntw.privilege-seat: card opened remainingMs=" +
            (result.state.replyDeadlineEpochMs - Date.now()))
        activeState = result.state
        displayCard = result.state.card
        expiryTimeout.interval = Math.max(1, result.state.replyDeadlineEpochMs - Date.now())
        expiryTimeout.restart()
        Qt.callLater(function() { if (root.opened) card.focusInput() })
    }

    // The shell host can tear a plugin down without a request token. Treat that as cancellation.
    function close() {
        expiryTimeout.stop()
        if (pendingVerification) {
            var verifier = pendingVerification
            pendingVerification = null
            verificationTimeout.stop()
            verifier.running = false
            verifier.destroy()
        }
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
        if (message) writeReply(state, message, false)
    }

    function writeReply(state, message, approval) {
        if (!state || !state.reply || !message) return
        var writer = replyProcess.createObject(root, {
            replyAddress: state.reply,
            replyServerPid: state.replyServerPid,
            replyServerStart: state.replyServerStart,
            message: message,
            approvalReply: approval === true
        })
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
        writeReply(result.state, result.message, true)
        // The target still decides the result. This local phase only removes the editable field.
        displayCard = Object.assign({}, result.state.card, {phase: "touch"})
        Qt.callLater(function() { if (root.opened) card.focusInput() })
    }

    Timer {
        id: verificationTimeout
        interval: 2000
        repeat: false
        onTriggered: {
            if (!root.pendingVerification) return
            var verifier = root.pendingVerification
            console.warn("ntw.privilege-seat: verifier timed out started=" + verifier.didStart +
                " exited=" + verifier.processExited + " output=" + verifier.outputComplete)
            root.pendingVerification = null
            verifier.running = false
            verifier.destroy()
        }
    }

    Component {
        id: verifierProcess
        Process {
            id: verifier
            property string rawEnvelope: ""
            property string verifiedOutput: ""
            property bool outputComplete: false
            property bool processExited: false
            property bool didStart: false
            property int exitCodeValue: -1
            property int exitStatusValue: -1
            command: ["/usr/libexec/omarchy-privilege/privilege-popup-verify"]
            clearEnvironment: true
            stdinEnabled: true
            stdout: StdioCollector {
                waitForEnd: true
                onStreamFinished: {
                    verifier.verifiedOutput = text
                    verifier.outputComplete = true
                    verifier.finishIfReady()
                }
            }
            function finishIfReady() {
                if (!processExited || !outputComplete) return
                if (root.pendingVerification === verifier) {
                    verificationTimeout.stop()
                    root.pendingVerification = null
                    root.acceptVerified(verifiedOutput, exitCodeValue, exitStatusValue)
                }
                destroy()
            }
            onStarted: {
                didStart = true
                write(rawEnvelope)
                rawEnvelope = ""
                stdinEnabled = false
            }
            onExited: function(exitCode, exitStatus) {
                exitCodeValue = exitCode
                exitStatusValue = exitStatus
                processExited = true
                finishIfReady()
            }
        }
    }

    Component {
        id: replyProcess
        Process {
            property string replyAddress: ""
            property int replyServerPid: 0
            property double replyServerStart: 0
            property string message: ""
            property bool didStart: false
            property bool approvalReply: false
            command: ["/usr/libexec/omarchy-privilege/privilege-popup-reply",
                replyAddress, String(replyServerPid), String(replyServerStart)]
            stdinEnabled: true
            onStarted: {
                didStart = true
                write(message)
                message = ""
                stdinEnabled = false
            }
            onExited: function(exitCode, exitStatus) {
                console.warn("ntw.privilege-seat: reply delivery approval=" + approvalReply +
                    " started=" + didStart +
                    " exit=" + exitCode + " status=" + exitStatus)
                destroy()
            }
        }
    }

    Timer {
        id: expiryTimeout
        repeat: false
        onTriggered: root.dismiss()
    }

    Timer {
        interval: 1000
        repeat: true
        running: root.opened
        onTriggered: {
            if (!root.activeState) return
            var remaining = root.activeState.replyDeadlineEpochMs - Date.now()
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
            anchors.horizontalCenter: parent.horizontalCenter
            y: Math.max(Commons.Style.space(14), (panel.height - card.anchorHeight) / 2)
            width: Math.min(implicitWidth, panel.width - Commons.Style.space(28))
            height: Math.min(implicitHeight, panel.height - y - Commons.Style.space(14))
            payload: root.displayCard
            onApproveRequested: function(pin) { root.submitPin(pin) }
            onCancelRequested: root.dismiss()
        }
    }
}
