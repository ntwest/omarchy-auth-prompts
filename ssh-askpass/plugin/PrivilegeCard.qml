// Standalone presentation component. The seat controller authenticates the challenge and owns
// the request-bound reply channel; this card only displays its verified context and emits input.
import QtQuick
import qs.Commons as Commons
import "PrivilegeModel.js" as PrivilegeModel

Item {
    id: root
    implicitWidth: Commons.Style.space(540)
    implicitHeight: Math.min(Commons.Style.space(620), Math.max(Commons.Style.space(300), contentColumn.implicitHeight + Commons.Style.spacing.panelPadding * 2))

    property var payload: ({})
    readonly property var details: PrivilegeModel.rows(payload)
    property string lastRequestId: ""
    property string lastPhase: ""
    property bool submitted: false
    property bool diagnosticsExpanded: false
    readonly property bool pinPhase: details !== null && ["approval", "pin", "retry"].indexOf(details.phase) !== -1
    readonly property bool canApprove: pinPhase && !details.preview && !submitted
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
        if (canApprove)
            pinInput.forceActiveFocus();
        else
            root.forceActiveFocus();
    }

    function scrollCommandToEnd() {
        var maximum = Math.max(0, commandScroll.contentHeight - commandScroll.height);
        commandScroll.contentY = maximum;
        return maximum > 0 && Math.abs(commandScroll.contentY - maximum) < 1;
    }

    Rectangle {
        anchors.fill: parent
        radius: Commons.Style.cornerRadius
        color: root.background
        border.color: root.accent
        border.width: Math.max(1, Commons.Style.space(2))

        Flickable {
            id: cardScroll
            anchors.fill: parent
            anchors.margins: Commons.Style.space(10)
            clip: true
            contentWidth: width
            contentHeight: contentColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: contentColumn
                width: cardScroll.width
                spacing: Commons.Style.space(7)

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.heading : "Remote root approval unavailable"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.body
                    font.bold: true
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.route : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.requester : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: "Verified command arguments"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    font.bold: true
                }

                Rectangle {
                    width: parent.width
                    height: Math.min(Commons.Style.space(214), Math.max(Commons.Style.space(96), commandText.implicitHeight + Commons.Style.space(16)))
                    radius: Commons.Style.cornerRadius
                    color: root.background
                    border.color: root.accent
                    border.width: Math.max(1, Commons.Style.space(1))

                    Flickable {
                        id: commandScroll
                        anchors.fill: parent
                        anchors.margins: Commons.Style.space(8)
                        clip: true
                        contentWidth: width
                        contentHeight: commandText.implicitHeight
                        boundsBehavior: Flickable.StopAtBounds

                        Text {
                            id: commandText
                            width: commandScroll.width
                            textFormat: Text.PlainText
                            text: root.details ? root.details.command : ""
                            color: root.foreground
                            font.family: "monospace"
                            font.pixelSize: Commons.Style.font.bodySmall
                            wrapMode: Text.WrapAnywhere
                        }
                    }
                }

                Text {
                    width: parent.width
                    visible: commandScroll.contentHeight > commandScroll.height
                    textFormat: Text.PlainText
                    text: "Scroll to inspect the complete command"
                    color: root.foreground
                    opacity: 0.72
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.seat : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.body
                    font.bold: true
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.expiry : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.action : "Missing verified request context"
                    bottomPadding: Commons.Style.space(1)
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Rectangle {
                    width: parent.width
                    height: Math.max(Commons.Style.space(42), Commons.Style.spacing.controlHeight)
                    visible: root.pinPhase
                    color: root.background
                    radius: Commons.Style.cornerRadius
                    border.color: root.accent
                    border.width: Math.max(1, Commons.Style.space(2))

                    Text {
                        anchors.left: parent.left
                        anchors.leftMargin: Commons.Style.space(9)
                        anchors.verticalCenter: parent.verticalCenter
                        visible: pinInput.text.length === 0
                        textFormat: Text.PlainText
                        text: "Security key PIN"
                        color: root.foreground
                        opacity: 0.5
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.body
                    }

                    TextInput {
                        id: pinInput
                        anchors.fill: parent
                        anchors.margins: Commons.Style.space(9)
                        verticalAlignment: TextInput.AlignVCenter
                        echoMode: TextInput.Password
                        passwordCharacter: "•"
                        color: root.foreground
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.body
                        readOnly: !root.canApprove
                        enabled: root.canApprove
                        onAccepted: root.submit()
                    }
                }

                Text {
                    width: parent.width
                    visible: root.details !== null
                    textFormat: Text.PlainText
                    text: (root.diagnosticsExpanded ? "▾ " : "▸ ") + "Diagnostics"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    activeFocusOnTab: true
                    Accessible.role: Accessible.Button
                    Accessible.name: "Diagnostics"
                    Accessible.description: root.diagnosticsExpanded ? "Expanded" : "Collapsed"
                    opacity: activeFocus ? 1 : 0.8
                    Keys.onPressed: function(event) {
                        if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter || event.key === Qt.Key_Space) {
                            root.diagnosticsExpanded = !root.diagnosticsExpanded;
                            event.accepted = true;
                        }
                    }
                    MouseArea { anchors.fill: parent; onClicked: root.diagnosticsExpanded = !root.diagnosticsExpanded }
                }

                Repeater {
                    model: root.diagnosticsExpanded && root.details ? root.details.diagnostics : []
                    delegate: Text {
                        required property var modelData
                        width: contentColumn.width
                        textFormat: Text.PlainText
                        text: modelData.text
                        color: root.foreground
                        font.family: "monospace"
                        font.pixelSize: Commons.Style.font.bodySmall
                        wrapMode: Text.WrapAnywhere
                    }
                }
                Text {
                    width: parent.width
                    visible: root.details && root.details.preview
                    textFormat: Text.PlainText
                    text: "PREVIEW — no input accepted"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    font.bold: true
                }
            }
        }
    }

    Keys.onPressed: function (event) {
        if (event.key === Qt.Key_Escape && root.canCancel) {
            root.cancelRequested();
            event.accepted = true;
        }
    }
}
