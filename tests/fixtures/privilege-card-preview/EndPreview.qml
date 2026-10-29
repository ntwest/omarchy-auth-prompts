import QtQuick
import QtQuick.Window
import "../../../ssh-askpass/plugin" as Plugin
import "../../../ssh-askpass/plugin/PrivilegeModel.js" as PrivilegeModel

Window {
    id: frame
    visible: true
    width: narrow ? 370 : 620
    height: card.height + 40
    color: "#101315"
    property bool narrow: false

    function bytes(value) {
        var result = [];
        for (var index = 0; index < value.length; index++)
            result.push(value.charCodeAt(index));
        return result;
    }

    Plugin.PrivilegeCard {
        id: card
        anchors.centerIn: parent
        width: frame.narrow ? 340 : 540
        height: implicitHeight
        payload: ({
            capability: {version: 3, completeContext: true, requestCleanup: true,
                combinedApproval: true, boundInvocation: true, boundReplySocket: true,
                signedEnvelope: true, ready: true},
            verified: true,
            phase: frame.narrow ? "queue" : "approval",
            requestId: "0123456789abcdef0123456789abcdef",
            requester: "omarchy-main",
            target: "omarchy-basement",
            seat: "omarchy-legion-laptop",
            requesterUser: "ntw",
            executionUser: "root",
            keyLabel: "0406",
            keyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            expiresInSeconds: 90,
            expiresLabel: "2026-10-23 13:45 EDT",
            argv: [Array(3900).fill(1), frame.bytes("MIDDLE_ARGUMENT"),
                frame.bytes("FINAL_ARGUMENT_REACHED_7F21")],
            preview: true
        })
    }

    Timer {
        interval: 700
        repeat: true
        running: true
        onTriggered: {
            if (!PrivilegeModel.validate(card.payload)) {
                console.error("fixture payload refused");
                Qt.exit(1);
                return;
            }
            if (!card.scrollCommandToEnd()) {
                console.error("command end is not reachable");
                Qt.exit(1);
                return;
            }
            var path = ".privilege-build/ui-preview/" +
                (frame.narrow ? "narrow-end.png" : "normal-end.png");
            card.grabToImage(function(image) {
                if (!image.saveToFile(path)) {
                    console.error("preview save failed: " + path);
                    Qt.exit(1);
                    return;
                }
                console.log("preview saved at command end: " + path);
                if (frame.narrow) Qt.quit();
                else frame.narrow = true;
            });
        }
    }
}
