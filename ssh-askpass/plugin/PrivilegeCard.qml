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
    readonly property bool pinPhase: details !== null && ["approval", "pin", "retry"].indexOf(details.phase) !== -1
    readonly property bool canApprove: pinPhase && !details.preview && !submitted
    readonly property bool canCancel: details !== null && !details.preview
    property color accent: Commons.Color.pick("remote-privilege.accent", "#e6a23c")
    property color background: Commons.Color.polkit.background
    property color foreground: Commons.Color.polkit.text
    property string fontFamily: Commons.Style.font.menuFamily

    signal approveRequested(string pin)
    signal cancelRequested

    onPayloadChanged: {
        var current = payload || ({});
        var requestId = String(current.requestId || "");
        var phase = String(current.phase || "");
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
            anchors.margins: Commons.Style.spacing.panelPadding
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
                    text: root.details ? "Key fingerprint: " + root.details.keyFingerprint : ""
                    color: root.foreground
                    opacity: 0.72
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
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
                    text: root.details ? "Request: " + root.details.requestId : ""
                    color: root.foreground
                    opacity: 0.72
                    font.family: "monospace"
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: {
                        if (!root.details)
                            return "Missing verified request context";
                        switch (root.details.phase) {
                        case "touch":
                            return "Touch the selected key to approve this root command";
                        case "queue":
                            return "Waiting for the authentication queue";
                        case "wait":
                            return "Waiting for the target result";
                        case "cancelled":
                            return "Request cancelled";
                        case "failed":
                            return "Approval failed";
                        case "retry":
                            return "Enter the PIN again to approve this root command";
                        default:
                            return "Enter PIN and approve this root command";
                        }
                    }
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
