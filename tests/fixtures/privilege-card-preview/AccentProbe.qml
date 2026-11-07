import QtQuick
import QtQuick.Window
import qs.Commons as Commons
import "../../../ssh-askpass/plugin" as Plugin
import "../../../.privilege-build/ui-preview" as Preview
import "../../../ssh-askpass/plugin/AskpassModel.js" as AskpassModel

Window {
    id: frame
    visible: true
    width: 620
    height: 620

    Plugin.PrivilegeCard {
        id: card
        anchors.centerIn: parent
        payload: ({})
    }

    Preview.SshFixture {
        id: ordinarySsh
        width: 620; height: 620; visible: false
        fixture: ({name:"ordinary-color",mode:"touch",presentation:AskpassModel.presentation({mode:"touch",verified:true,label:"ntw@Laptop"})})
    }
    Preview.SshFixture {
        id: delegatedSsh
        width: 620; height: 620; visible: false
        fixture: ({name:"delegated-color",mode:"touch",seatDetails:"Laptop → Main",presentation:AskpassModel.presentation({mode:"touch",verified:true,label:"ntw@Main",seatDetails:"Laptop → Main"})})
    }
    function checkColors(name) {
        var local = Commons.Color.polkit.accent
        var ssh = card.sshAccent
        var remote = card.accent
        if (ordinarySsh.remoteApproval || !delegatedSsh.remoteApproval ||
            card.colorDistance(delegatedSsh.accent, ordinarySsh.accent) < 0.28 ||
            card.colorDistance(delegatedSsh.accent, local) < 0.28 ||
            card.contrast(delegatedSsh.accent, card.background) < 3 ||
            card.colorDistance(delegatedSsh.accent, remote) > 0.01 ||
            ssh.a < 0.9 || remote.a < 0.9 ||
            card.contrast(ssh, card.background) < 3 ||
            card.contrast(remote, card.background) < 3 ||
            card.colorDistance(local, ssh) < 0.28 ||
            card.colorDistance(local, remote) < 0.28 ||
            card.colorDistance(ssh, remote) < 0.28) {
            console.error(name + ": approval accents are not readable and distinct")
            Qt.exit(1)
            return false
        }
        console.log(name + ": three readable, distinct approval accents")
        return true
    }

    Timer {
        interval: 50
        running: true
        repeat: false
        onTriggered: {
            if (!frame.checkColors("dark theme with nearby amber"))
                return
            Commons.Color.polkit.background = "#f8fafc"
            Commons.Color.polkit.accent = "#1f4f75"
            Commons.Color.remoteOverride = "#1f4f75"
            Commons.Color.sshOverride = "#1f4f75"
            Qt.callLater(function() {
                if (!frame.checkColors("light theme with colliding overrides"))
                    return
                Commons.Color.remoteOverride = "#00000000"
                Qt.callLater(function() {
                    if (frame.checkColors("transparent remote override"))
                        Qt.quit()
                })
            })
        }
    }
}
