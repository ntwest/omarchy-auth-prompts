// Presentation only. The caller owns authentication, secrets after submission and cancellation.
import QtQuick
import qs.Commons as Commons

FocusScope {
    id: root
    implicitWidth: Commons.Style.space(detailsExpanded ? 720 : command.length ? 540 : 400)
    implicitHeight: Math.min(Commons.Style.space(720), body.implicitHeight + padding * 2)
    readonly property real compactHeight: compactContent.implicitHeight + padding * 2
    property real collapsedHeight: 0
    readonly property real anchorHeight: detailsExpanded && collapsedHeight > 0 ? collapsedHeight : compactHeight
    property string title: "Authenticate"
    property string requestKind: ""
    readonly property string summary: requesterSummary()
    property string subtitle: ""
    property string command: ""
    property string description: ""
    property string promptLabel: "Password"
    property string status: ""
    property bool iconOnly: false
    property string warning: ""
    property var detailRows: []
    property var requestingProcess: null
    property string processUnavailableText: "Requesting process: Unavailable"
    readonly property var allDetails: processRows().concat(agentRows(), (requestKind === "SSH" || requestKind === "Git") ? [{text: "Destination: " + title}] : [], iconOnly && status ? [{text: "Authentication instruction: " + status}] : [], detailRows)
    property string requestIdentity: ""
    property bool detailsExpanded: false
    property bool showInput: true
    property bool secret: true
    property bool inputGuard: false
    property bool inputReadOnly: false
    property bool submitEnabled: true
    property bool cancelEnabled: true
    property bool showSubmit: true
    property bool submitOnEnter: true
    property bool preview: false
    property bool previewTag: true
    property color cardBorder: error ? errorColor : accent
    property int cardBorderWidth: Math.max(1, Commons.Style.space(2))
    property bool error: false
    property bool dimIcon: false
    property bool blinkIcon: false
    property string icon: "\uf43d"
    property string submitLabel: "Authorize"
    property string cancelLabel: "Cancel"
    property color accent: Commons.Color.polkit.accent
    property color background: Commons.Color.polkit.background
    property color foreground: Commons.Color.polkit.text
    property color errorColor: Commons.Color.polkit.textError
    property string fontFamily: Commons.Style.font.menuFamily
    readonly property int padding: Commons.Style.space(16)
    property alias input: credentialInput
    property alias focusTarget: focusSink
    property bool initialized: false
    signal submitRequested
    signal cancelRequested

    function processIdentity() {
        var value = requestingProcess
        if (!value || !Number.isSafeInteger(value.pid) || value.pid <= 0 ||
                !Number.isSafeInteger(value.start) || value.start <= 0 ||
                typeof value.program !== "string" || !value.program.length)
            return null
        return value
    }
    function requesterSummary() {
        if (requestKind === "SSH") return title === "SSH" ? "SSH" : "SSH " + title
        var value = processIdentity()
        if (!value) return requestKind === "pkexec" && !title.trim() ? "Authorize" : title
        if (!requestKind) return title
        var name = String(value.requester || value.program).replace(/\s*\(pid\b.*$/, "").trim()
        name = name.charAt(0).toUpperCase() + name.slice(1)
        return name + " · " + requestKind
    }
    function processRows() {
        var value = processIdentity()
        var reportedBy = requestingProcess && typeof requestingProcess.reportedBy === "string" ? requestingProcess.reportedBy : ""
        if (!value) {
            var unavailable = [{text: root.processUnavailableText}]
            if (reportedBy) unavailable.push({text: "Reported by: " + reportedBy})
            return unavailable
        }
        var result = [{text: (reportedBy ? "Remote job process: " : "Process: ") + value.program + " (PID " + value.pid + ")"},
            {text: "Process start identity: " + value.start}]
        if (value.requester && !reportedBy) result.push({text: "Started by: " + value.requester})
        if (reportedBy) result.push({text: "Reported by: " + reportedBy})
        else if (value.source) result.push({text: "Process details source: " + value.source})
        return result
    }
    function agentRows() {
        var context = requestingProcess && requestingProcess.agentContext
        if (!context || typeof context !== "object") return []
        var labels = {agent: "Agent", session: "Session", cwd: "Working directory", reason: "Reason"}
        var rows = []
        for (var key in labels) {
            var value = context[key]
            if (typeof value === "string" && value.length && value.length <= (key === "cwd" ? 1024 : 512))
                rows.push({text: labels[key] + ": " + value})
        }
        return rows.length ? [{text: "Agent context — provided by the requesting application"}].concat(rows) : []
    }
    function focusInput() {
        if (showInput && !inputReadOnly) credentialInput.forceActiveFocus()
        else focusSink.forceActiveFocus()
    }
    function requestSubmit() {
        if (!preview && !inputGuard && submitEnabled && showSubmit)
            submitRequested()
    }
    function toggleDetails() {
        if (!detailsExpanded) collapsedHeight = compactHeight
        detailsExpanded = !detailsExpanded
    }
    function requestCancel() {
        if (!inputGuard && cancelEnabled)
            cancelRequested()
    }
    function scrollCommandToEnd() {
        var maximum = Math.max(0, commandScroll.contentHeight - commandScroll.height)
        commandScroll.contentY = maximum
        return maximum > 0
    }
    onRequestIdentityChanged: {
        if (initialized) {
            credentialInput.text = ""
            detailsExpanded = false
            contentScroll.contentY = 0
        }
    }
    onShowInputChanged: {
        if (initialized) {
            if (!showInput) credentialInput.text = ""
            if (activeFocus) Qt.callLater(focusInput)
        }
    }
    onDetailsExpandedChanged: {
        if (detailsExpanded && collapsedHeight <= 0) collapsedHeight = compactHeight
        if (!detailsExpanded) {
            collapsedHeight = 0
            if (initialized) Qt.callLater(function() { if (!root.detailsExpanded) root.focusInput() })
        }
    }
    Component.onCompleted: initialized = true
    Keys.priority: Keys.BeforeItem
    Keys.onPressed: function(event) {
        if (root.inputGuard) {
            event.accepted = true
        } else if (event.key === Qt.Key_Escape) {
            root.requestCancel()
            event.accepted = true
        }
    }

    Rectangle {
        anchors.fill: parent
        radius: Commons.Style.cornerRadius
        color: root.background
        border.color: root.cardBorder
        border.width: root.cardBorderWidth
    }
    Flickable {
        id: contentScroll
        objectName: "contentScroll"
        activeFocusOnTab: true
        Accessible.role: Accessible.Pane
        Accessible.name: "Authentication details and controls"
        Accessible.description: "Use Up, Down, Page Up and Page Down to scroll"
        Keys.onPressed: function(event) {
            var amount = event.key === Qt.Key_PageDown ? height : event.key === Qt.Key_Down ? 32 : event.key === Qt.Key_PageUp ? -height : event.key === Qt.Key_Up ? -32 : 0
            if (amount !== 0) {
                contentY = Math.max(0, Math.min(Math.max(0, contentHeight - height), contentY + amount))
                event.accepted = true
            }
        }
        anchors.fill: parent
        anchors.margins: root.padding
        contentWidth: width
        contentHeight: body.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        Column {
            id: body
            width: contentScroll.width
            spacing: Commons.Style.space(12)
            Column {
                id: compactContent
                width: parent.width
                spacing: Commons.Style.space(12)
            Text {
                width: parent.width
                text: root.summary
                maximumLineCount: 1
                elide: Text.ElideRight
                textFormat: Text.PlainText
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                font.bold: false
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                Accessible.role: Accessible.Heading
                Accessible.name: text
            }
            Text {
                width: parent.width
                visible: text.length > 0
                text: root.subtitle
                textFormat: Text.PlainText
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            }
            Rectangle {
                width: parent.width
                height: Math.min(Commons.Style.space(180), commandText.implicitHeight + Commons.Style.space(20))
                visible: root.command.length > 0
                color: Qt.rgba(root.accent.r, root.accent.g, root.accent.b, 0.06)
                radius: Commons.Style.cornerRadius
                border.color: root.accent
                border.width: 1
                Flickable {
                    id: commandScroll
                    objectName: "commandScroll"
                    anchors.fill: parent
                    anchors.margins: Commons.Style.space(10)
                    contentWidth: width
                    contentHeight: commandText.implicitHeight
                    clip: true
                    activeFocusOnTab: true
                    boundsBehavior: Flickable.StopAtBounds
                    Accessible.role: Accessible.Pane
                    Accessible.name: "Complete command"
                    Accessible.description: "Use Up, Down, Page Up and Page Down to scroll the complete command"
                    Accessible.onScrollDownAction: contentY = Math.min(contentHeight - height, contentY + 60)
                    Accessible.onScrollUpAction: contentY = Math.max(0, contentY - 60)
                    Keys.onPressed: function(event) {
                        var amount = event.key === Qt.Key_PageDown ? height : event.key === Qt.Key_Down ? 32 : event.key === Qt.Key_PageUp ? -height : event.key === Qt.Key_Up ? -32 : 0
                        if (amount !== 0) {
                            contentY = Math.max(0, Math.min(Math.max(0, contentHeight - height), contentY + amount))
                            event.accepted = true
                        }
                    }
                    Text {
                        id: commandText
                        width: parent.width
                        text: root.command
                        textFormat: Text.PlainText
                        font.family: "monospace"
                        font.pixelSize: Commons.Style.font.bodySmall
                        color: root.foreground
                        wrapMode: Text.WrapAnywhere
                        Accessible.name: text
                    }
                }
            }
            Flickable {
                width: parent.width
                height: Math.min(Commons.Style.space(120), descriptionText.implicitHeight)
                visible: root.description.length > 0
                contentWidth: width
                contentHeight: descriptionText.implicitHeight
                clip: true
                activeFocusOnTab: true
                boundsBehavior: Flickable.StopAtBounds
                Accessible.role: Accessible.Pane
                Accessible.name: "Request description"
                Keys.onPressed: function(event) {
                    var amount = event.key === Qt.Key_PageDown ? height : event.key === Qt.Key_Down ? 32 : event.key === Qt.Key_PageUp ? -height : event.key === Qt.Key_Up ? -32 : 0
                    if (amount !== 0) {
                        contentY = Math.max(0, Math.min(Math.max(0, contentHeight - height), contentY + amount))
                        event.accepted = true
                    }
                }
                Text {
                    id: descriptionText
                    width: parent.width
                    text: root.description
                    textFormat: Text.PlainText
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.bodySmall
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
            }
            Text {
                width: parent.width
                visible: text.length > 0
                text: root.warning
                textFormat: Text.PlainText
                color: root.errorColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                font.bold: true
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                Accessible.name: text
            }
            Text {
                width: parent.width
                visible: text.length > 0 && !root.iconOnly
                text: root.status
                textFormat: Text.PlainText
                color: root.error ? root.errorColor : root.foreground
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            }
            Item {
                id: focusSink
                width: parent.width
                height: Commons.Style.space(48)
                focus: true
                Keys.onReturnPressed: if (!root.showInput && root.submitOnEnter) root.requestSubmit()
                Keys.onEnterPressed: if (!root.showInput && root.submitOnEnter) root.requestSubmit()
                Text {
                    id: waitingIcon
                    Accessible.role: Accessible.StaticText
                    Accessible.name: root.status || "Waiting for authentication"
                    anchors.centerIn: parent
                    visible: !root.showInput
                    text: root.icon
                    textFormat: Text.PlainText
                    color: root.accent
                    opacity: root.dimIcon ? 0.45 : 1
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.space(32)
                    SequentialAnimation {
                        running: root.blinkIcon && waitingIcon.visible
                        loops: Animation.Infinite
                        onRunningChanged: if (!running) waitingIcon.opacity = root.dimIcon ? 0.45 : 1
                        NumberAnimation { target: waitingIcon; property: "opacity"; to: 0.35; duration: 450 }
                        NumberAnimation { target: waitingIcon; property: "opacity"; to: 1; duration: 450 }
                    }
                }
                Rectangle {
                    anchors.fill: parent
                    visible: root.showInput
                    color: "transparent"
                    border.color: root.cardBorder
                    border.width: 1
                    radius: Commons.Style.cornerRadius
                    TextInput {
                        id: credentialInput
                        objectName: "credentialInput"
                        anchors.fill: parent
                        anchors.margins: Commons.Style.space(10)
                        verticalAlignment: TextInput.AlignVCenter
                        clip: true
                        color: root.foreground
                        selectionColor: root.accent
                        selectedTextColor: root.background
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.body
                        echoMode: root.secret ? TextInput.Password : TextInput.Normal
                        passwordCharacter: "\u2022"
                        readOnly: root.inputReadOnly || root.inputGuard || root.preview
                        activeFocusOnTab: true
                        visible: root.showInput
                        onAccepted: if (root.submitOnEnter) root.requestSubmit()
                        Accessible.name: root.promptLabel
                        Accessible.description: root.summary
                    }
                    Text {
                        anchors.fill: credentialInput
                        verticalAlignment: Text.AlignVCenter
                        visible: credentialInput.text.length === 0
                        text: root.promptLabel
                        textFormat: Text.PlainText
                        color: root.foreground
                        opacity: 0.55
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.body
                        Accessible.ignored: true
                    }
                    MouseArea {
                        anchors.fill: parent
                        onClicked: credentialInput.forceActiveFocus()
                    }
                }
            }
            Row {
                width: parent.width
                Item { width: Math.max(0, parent.width - detailsToggle.width); height: 1 }
                CardButton {
                    id: detailsToggle
                    objectName: "detailsToggle"
                    label: "Details"
                    enabled: !root.inputGuard
                    checkable: true
                    checked: root.detailsExpanded
                    onActivated: root.toggleDetails()
                }
            }
            Text {
                width: parent.width
                visible: root.preview && root.previewTag
                text: "PREVIEW — no input accepted"
                textFormat: Text.PlainText
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                color: root.foreground
                opacity: 0.6
            }
            }
            Flickable {
                id: detailsScroll
                objectName: "detailsScroll"
                visible: root.detailsExpanded
                width: parent.width
                height: Math.min(Commons.Style.space(480), detailsText.implicitHeight)
                contentWidth: width
                contentHeight: detailsText.implicitHeight
                clip: true
                activeFocusOnTab: true
                boundsBehavior: Flickable.StopAtBounds
                Accessible.role: Accessible.Pane
                Accessible.name: "Request details"
                Accessible.description: "Use Up, Down, Page Up and Page Down to scroll. Escape cancels the request."
                Keys.onPressed: function(event) {
                    var amount = event.key === Qt.Key_PageDown ? height : event.key === Qt.Key_Down ? 32 : event.key === Qt.Key_PageUp ? -height : event.key === Qt.Key_Up ? -32 : 0
                    if (amount !== 0) {
                        contentY = Math.max(0, Math.min(Math.max(0, contentHeight - height), contentY + amount))
                        event.accepted = true
                    } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                        event.accepted = true
                    }
                }
                Column {
                    id: detailsText
                    objectName: "detailsPanel"
                    width: parent.width
                    spacing: Commons.Style.space(9)
                    Text {
                        width: parent.width
                        visible: root.command.length > 0
                        text: "Command:\n" + root.command
                        textFormat: Text.PlainText
                        color: root.foreground
                        font.family: "monospace"
                        font.pixelSize: Commons.Style.font.bodySmall
                        wrapMode: Text.WrapAnywhere
                    }
                    Repeater {
                        model: root.detailsExpanded ? root.allDetails : []
                        delegate: Text {
                            required property var modelData
                            required property int index
                            objectName: "detailRow" + index
                            width: detailsText.width
                            text: String(modelData.text || "")
                            textFormat: Text.PlainText
                            color: root.foreground
                            font.family: "monospace"
                            font.pixelSize: Commons.Style.font.bodySmall
                            wrapMode: Text.WrapAnywhere
                            Accessible.name: text
                        }
                    }
                }
            }
        }
    }

    component CardButton: Rectangle {
        property string label: ""
        property bool primary: false
        property bool checkable: false
        property bool checked: false
        signal activated
        width: Math.max(Commons.Style.space(70), buttonText.implicitWidth + Commons.Style.space(20))
        height: Commons.Style.space(36)
        radius: Commons.Style.cornerRadius
        color: primary ? root.accent : "transparent"
        opacity: enabled ? 1 : 0.45
        border.color: root.accent
        border.width: 1
        activeFocusOnTab: true
        Accessible.role: Accessible.Button
        Accessible.name: label
        Accessible.checkable: checkable
        Accessible.checked: checked
        Accessible.onPressAction: if (enabled) activated()
        Keys.onPressed: function(event) {
            if (enabled && (event.key === Qt.Key_Return || event.key === Qt.Key_Enter || event.key === Qt.Key_Space)) {
                activated()
                event.accepted = true
            }
        }
        Text {
            id: buttonText
            anchors.centerIn: parent
            text: parent.label
            textFormat: Text.PlainText
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.bodySmall
            color: parent.primary ? root.background : root.foreground
        }
        MouseArea { anchors.fill: parent; onClicked: if (parent.enabled) parent.activated() }
    }
}
