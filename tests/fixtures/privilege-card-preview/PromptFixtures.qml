// Template emitted into the ignored preview directory by build-prompt-fixtures.js.
import QtQuick
import QtQuick.Window
import QtTest
import qs.Commons as Commons
import "__ROOT_COMPONENTS__" as Plugin
import "FixtureData.js" as FixtureData

Window {
    id: frame
    visible: true
    width: narrow ? 372 : 620
    height: shortScreen ? 360 : 820
    color: Commons.Color.polkit.background
    property int stateIndex: 0
    property bool capturing: false
    property bool narrow: false
    property bool shortScreen: false
    readonly property var fixture: FixtureData.states[stateIndex]

    Rectangle { anchors.fill: parent; color: Commons.Color.polkit.background }

    Component { id: ssh; SshFixture { fixture: frame.fixture } }
    Component { id: local; PolkitFixture { fixture: frame.fixture } }
    Component {
        id: remote
        Item {
            Plugin.PrivilegeCard {
                id: card
                anchors.centerIn: parent
                width: frame.narrow ? 340 : 540
                height: Math.min(implicitHeight, parent.height - 40)
                payload: frame.fixture.payload
                diagnosticsExpanded: frame.fixture.expanded === true
            }
            function prepare() { card.diagnosticsExpanded = frame.fixture.expanded === true }
        }
    }
    Component { id: closed; Item {} }
    Loader {
        id: visual
        anchors.fill: parent
        sourceComponent: frame.fixture.type === "root" ? remote : frame.fixture.type === "ssh" ? ssh :
            frame.fixture.type === "local" ? local : closed
        onLoaded: {
            item.width = Qt.binding(function() { return visual.width })
            item.height = Qt.binding(function() { return visual.height })
        }
    }
    Text {
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.margins: 8
        text: "PREVIEW · " + frame.fixture.name + (frame.shortScreen ? " · short screen" : "")
        textFormat: Text.PlainText
        color: Commons.Color.polkit.text
        font.pixelSize: 12
    }
    function revealMarker(item) {
        if (item.text !== undefined && String(item.text).indexOf("FINAL_") !== -1) {
            var viewport = item.parent.contentY !== undefined ? item.parent : item.parent.parent
            if (viewport.contentY === undefined) return false
            viewport.contentY = Math.max(0, viewport.contentHeight - viewport.height)
            var reached = viewport.contentY > 0 && Math.abs(viewport.contentY - (viewport.contentHeight - viewport.height)) < 1
            var ancestor = viewport.parent
            while (ancestor && ancestor !== frame.contentItem) {
                if (ancestor.contentY !== undefined)
                    ancestor.contentY = Math.max(0, ancestor.contentHeight - ancestor.height)
                ancestor = ancestor.parent
            }
            return reached
        }
        for (var index = 0; index < item.children.length; index++)
            if (revealMarker(item.children[index])) return true
        return false
    }
    TestEvent { id: keyEvents }
    function disclosure(item) {
        if (item.activeFocusOnTab && item.text !== undefined && String(item.text).indexOf("Diagnostics") !== -1)
            return item
        for (var index = 0; index < item.children.length; index++) {
            var found = disclosure(item.children[index])
            if (found) return found
        }
        return null
    }
    function checkDisclosureKeys() {
        var control = disclosure(visual.item)
        if (!control) { console.error("diagnostics control missing"); return false }
        visual.item.diagnosticsExpanded = false
        frame.requestActivate()
        control.forceActiveFocus()
        if (!keyEvents.keyClick(Qt.Key_Space, Qt.NoModifier, 0) || !visual.item.diagnosticsExpanded) { console.error("Space did not expand diagnostics"); return false }
        if (!keyEvents.keyClick(Qt.Key_Return, Qt.NoModifier, 0) || visual.item.diagnosticsExpanded) { console.error("Enter did not collapse diagnostics"); return false }
        keyEvents.keyClick(Qt.Key_Escape, Qt.NoModifier, 0)
        if (visual.item.dismissCount !== 1) { console.error("Escape did not dismiss focused diagnostics"); return false }
        visual.item.diagnosticsExpanded = true
        console.log("disclosure Space/Enter and focused Escape passed")
        return true
    }
    Timer {
        interval: 160
        running: true
        repeat: true
        onTriggered: {
            if (frame.capturing) return
            frame.capturing = true
            if (frame.fixture.type === "root") visual.item.prepare()
            if (frame.fixture.name === "delegated-diagnostics" && !frame.narrow && !frame.checkDisclosureKeys()) {
                console.error("focused disclosure keyboard behavior failed"); Qt.exit(1); return
            }
            if (frame.fixture.end && !frame.revealMarker(visual.item)) {
                console.error("final marker not reachable: " + frame.fixture.name)
                Qt.exit(1)
                return
            }
            var name = frame.fixture.name + (frame.narrow ? "-narrow" : "-normal") + (frame.shortScreen ? "-short" : "")
            frame.contentItem.grabToImage(function(result) {
                var filename = ".privilege-build/ui-preview/" + name + ".png"
                if (!result.saveToFile(filename)) { console.error("cannot save " + filename); Qt.exit(1); return }
                console.log("saved " + filename)
                if (!frame.narrow) frame.narrow = true
                else if (!frame.shortScreen && frame.fixture.name === "delegated-long-end") frame.shortScreen = true
                else {
                    frame.narrow = false
                    frame.shortScreen = false
                    if (frame.stateIndex + 1 === FixtureData.states.length) { Qt.quit(); return }
                    frame.stateIndex++
                }
                Commons.Color.polkit.background = frame.fixture.light ? "#f8fafc" : "#101315"
                Commons.Color.polkit.text = frame.fixture.light ? "#101315" : "#e6e9eb"
                frame.capturing = false
            })
        }
    }
}
