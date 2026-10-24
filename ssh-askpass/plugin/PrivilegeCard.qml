// Standalone presentation component. The seat controller authenticates the challenge and owns
// the request-bound reply channel; this card only displays its verified context and emits input.
import QtQuick
import qs.Commons
import "PrivilegeModel.js" as PrivilegeModel

Item {
    id: root
    implicitWidth: Style.space(540)
    implicitHeight: Style.space(620)

    property var payload: ({})
    readonly property var details: PrivilegeModel.rows(payload)
    property string lastRequestId: ""
    property string lastPhase: ""
    property bool submitted: false
    readonly property bool canApprove: details !== null && !details.preview && !submitted && ["approval", "pin", "retry"].indexOf(details.phase) !== -1
    readonly property bool canCancel: details !== null && !details.preview
    property color accent: Color.pick("remote-privilege.accent", "#e6a23c")
    property color background: Color.polkit.background
    property color foreground: Color.polkit.text
    property string fontFamily: Style.font.menuFamily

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

    Rectangle {
        anchors.fill: parent
        radius: Style.cornerRadius
        color: root.background
        border.color: root.accent
        border.width: Math.max(1, Style.space(2))

        Flickable {
            id: cardScroll
            anchors.fill: parent
            anchors.margins: Style.spacing.panelPadding
            clip: true
            contentWidth: width
            contentHeight: contentColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: contentColumn
                width: cardScroll.width
                spacing: Style.space(7)

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.heading : "Remote root approval unavailable"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
                    font.bold: true
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.route : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.requester : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: "Verified command arguments"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                }

                Rectangle {
                    width: parent.width
                    height: Style.space(214)
                    radius: Style.cornerRadius
                    color: root.background
                    border.color: root.accent
                    border.width: Math.max(1, Style.space(1))

                    Flickable {
                        id: commandScroll
                        anchors.fill: parent
                        anchors.margins: Style.space(8)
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
                            font.pixelSize: Style.font.bodySmall
                            wrapMode: Text.WrapAnywhere
                        }
                    }
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.seat : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.body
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
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? root.details.expiry : ""
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? "Request: " + root.details.requestId : ""
                    color: root.foreground
                    opacity: 0.72
                    font.family: "monospace"
                    font.pixelSize: Style.font.bodySmall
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
                    font.pixelSize: Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }

                Rectangle {
                    width: parent.width
                    height: Math.max(Style.space(42), Style.spacing.controlHeight)
                    visible: root.canApprove
                    color: root.background
                    radius: Style.cornerRadius
                    border.color: root.accent
                    border.width: Math.max(1, Style.space(2))

                    TextInput {
                        id: pinInput
                        anchors.fill: parent
                        anchors.margins: Style.space(9)
                        verticalAlignment: TextInput.AlignVCenter
                        echoMode: TextInput.Password
                        passwordCharacter: "•"
                        color: root.foreground
                        font.family: root.fontFamily
                        font.pixelSize: Style.font.body
                        readOnly: !root.canApprove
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
                    font.pixelSize: Style.font.bodySmall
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
