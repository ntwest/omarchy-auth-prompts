import QtQuick
import QtQuick.Window
import qs.Commons as Commons
import "../../../ssh-askpass/plugin" as Plugin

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

    function checkColors(name) {
        var local = Commons.Color.polkit.accent
        var ssh = card.sshAccent
        var remote = card.accent
        if (ssh.a < 0.9 || remote.a < 0.9 ||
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
