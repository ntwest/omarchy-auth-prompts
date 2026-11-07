// Standalone presentation component. The seat controller authenticates the challenge and owns
// the request-bound reply channel; this card only displays its verified context and emits input.
import QtQuick
import qs.Commons as Commons
import "PrivilegeModel.js" as PrivilegeModel
import "AuthUi" as SharedAuth

Item {
    id: root
    implicitWidth: authCard.implicitWidth
    implicitHeight: authCard.implicitHeight
    readonly property real anchorHeight: authCard.anchorHeight

    property var payload: ({})
    property alias pinInput: authCard.input
    property real deadlineMs: 0
    property real nowMs: Date.now()
    readonly property var viewPayload: {
        var copy = Object.assign({}, payload)
        if (deadlineMs > 0) {
            copy.expiresInSeconds = Math.max(0, Math.min(Number(payload.expiresInSeconds || 0), Math.ceil((deadlineMs - nowMs) / 1000)))
            if (copy.expiresInSeconds === 0 && ["approval", "pin", "retry", "touch", "queue"].indexOf(copy.phase) !== -1)
                copy.phase = "expired"
        }
        return copy
    }
    readonly property var presentation: PrivilegeModel.presentation(viewPayload)
    readonly property var details: PrivilegeModel.rows(payload)
    property string lastRequestId: ""
    property string lastPhase: ""
    property bool submitted: false
    property alias diagnosticsExpanded: authCard.detailsExpanded
    readonly property bool pinPhase: presentation !== null && presentation.showInput
    readonly property bool canApprove: details !== null && pinPhase && !details.preview && !submitted
    readonly property bool canCancel: details !== null && !details.preview
    property color background: Commons.Color.polkit.background
    property color foreground: Commons.Color.polkit.text
    property color preferredAccent: Commons.Color.pick("remote-privilege.accent", "#e6a23c")
    property color preferredSshAccent: {
        var override = Commons.Color.pick("ssh-askpass.accent", "")
        if (override)
            return override
        var local = Commons.Color.polkit.accent
        if (local.hslSaturation < 0.2)
            return "#3fa7d6"
        return Qt.hsla((local.hslHue + 0.5) % 1, Math.min(local.hslSaturation, 0.85),
            Math.min(Math.max(local.hslLightness, 0.58), 0.72), 1)
    }
    readonly property color sshAccent: selectAccent(preferredSshAccent, [Commons.Color.polkit.accent])
    property color accent: selectAccent(preferredAccent, [Commons.Color.polkit.accent, sshAccent])
    property string fontFamily: Commons.Style.font.menuFamily

    signal approveRequested(string pin)
    signal cancelRequested

    function linearChannel(value) {
        return value <= 0.04045 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4)
    }

    function luminance(value) {
        return 0.2126 * linearChannel(value.r) + 0.7152 * linearChannel(value.g) +
            0.0722 * linearChannel(value.b)
    }

    function contrast(first, second) {
        var a = luminance(first)
        var b = luminance(second)
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
    }

    function colorDistance(first, second) {
        return Math.hypot(first.r - second.r, first.g - second.g, first.b - second.b)
    }

    function selectAccent(preferred, exclusions) {
        var choices = [preferred, Qt.rgba(0.25, 0.65, 0.84, 1), Qt.rgba(0.67, 0.40, 0.81, 1),
            Qt.rgba(0.91, 0.63, 0.24, 1), Qt.rgba(0.13, 0.45, 0.52, 1),
            Qt.rgba(0.39, 0.23, 0.52, 1)]
        var best = choices[0]
        var bestScore = -1
        for (var index = 0; index < choices.length; index++) {
            var candidate = choices[index]
            var readability = contrast(candidate, background)
            var separation = 2
            for (var other = 0; other < exclusions.length; other++)
                separation = Math.min(separation, colorDistance(candidate, exclusions[other]))
            if (candidate.a >= 0.9 && readability >= 3 && separation >= 0.28)
                return candidate
            var score = Math.min(candidate.a / 0.9, readability / 3, separation / 0.28)
            if (score > bestScore) {
                best = candidate
                bestScore = score
            }
        }
        return best
    }

    onPayloadChanged: {
        var current = payload || ({});
        var requestId = String(current.requestId || "");
        var phase = String(current.phase || "");
        var candidate = Date.now() + Number(current.expiresInSeconds || 0) * 1000;
        deadlineMs = requestId !== lastRequestId || deadlineMs === 0 ? candidate : Math.min(deadlineMs, candidate);
        nowMs = Date.now();
        if (requestId !== lastRequestId)
            diagnosticsExpanded = false;
        if (requestId !== lastRequestId || phase !== lastPhase) {
            pinInput.text = "";
            submitted = false;
            lastRequestId = requestId;
            lastPhase = phase;
        }
    }

    function submit() {
        if (!canApprove || pinInput.text.length === 0)
            return;
        var pin = pinInput.text;
        pinInput.text = "";
        submitted = true;
        approveRequested(pin);
    }

    function focusInput() {
        authCard.focusInput()
    }

    function scrollCommandToEnd() {
        return authCard.scrollCommandToEnd()
    }

    Timer {
        interval: 250
        repeat: true
        running: root.details !== null && ["approval", "pin", "retry", "touch", "queue"].indexOf(String(root.payload.phase || "")) !== -1
        onTriggered: {
            root.nowMs = Date.now()
            if (!root.pinPhase) pinInput.text = ""
        }
    }
    SharedAuth.AuthCard {
        id: authCard
        objectName: "authCard"
        anchors.fill: parent
        title: root.presentation ? root.presentation.title : "Request unavailable"
        command: root.presentation ? root.presentation.command : ""
        promptLabel: root.presentation ? root.presentation.promptLabel : "Security-key PIN"
        status: root.presentation ? root.presentation.status : "This request cannot be verified."
        iconOnly: root.presentation !== null && root.presentation.phase === "touch"
        warning: root.presentation ? root.presentation.warning : ""
        detailRows: root.presentation ? root.presentation.details : []
        requestIdentity: String(root.payload.requestId || "")
        processUnavailableText: "Remote process details unavailable"
        showInput: root.presentation !== null && root.presentation.showInput
        showSubmit: root.presentation !== null && root.presentation.showSubmit
        submitLabel: "Approve"
        cancelLabel: root.presentation ? root.presentation.cancelLabel : "Close"
        inputReadOnly: !root.canApprove
        submitEnabled: root.canApprove
        cancelEnabled: root.canCancel || !!root.payload.preview
        preview: !!root.payload.preview
        accent: root.accent
        background: root.background
        foreground: root.foreground
        fontFamily: root.fontFamily
        onSubmitRequested: root.submit()
        onCancelRequested: root.cancelRequested()
    }
}
