import QtQuick
import QtTest
import "../../../auth-ui" as SharedAuth
import "../../../ssh-askpass/plugin" as RemoteUi

TestCase {
    id: tests
    name: "SharedAuthCard"
    width: 620
    height: 820
    visible: true
    when: windowShown
    property var card
    Component {
        id: factory
        SharedAuth.AuthCard {
            width: 540
            height: 760
            title: "Run as root on Laptop"
            command: "/usr/bin/id -u"
            promptLabel: "PIN for key 0407"
            detailRows: [{text: "Requesting process: Unavailable", level: "metadata"}]
            requestIdentity: "first"
        }
    }
    Component {
        id: remoteFactory
        RemoteUi.PrivilegeCard {
            width: 540; height: implicitHeight
            payload: ({capability:{version:3,completeContext:true,requestCleanup:true,combinedApproval:true,boundInvocation:true,boundReplySocket:true,signedEnvelope:true,ready:true},
                verified:true,phase:"pin",requestId:"0123456789abcdef0123456789abcdef",requester:"Laptop",target:"Laptop",seat:"Main",
                requesterUser:"ntw",executionUser:"root",keyLabel:"0407",keyFingerprint:"SHA256:"+"A".repeat(43),
                expiresInSeconds:1,expiresLabel:"Test deadline",argv:[[47,98,105,110,47,116,114,117,101]],preview:false})
        }
    }
    SignalSpy { id: submits; signalName: "submitRequested" }
    SignalSpy { id: cancels; signalName: "cancelRequested" }
    function init() {
        card = createTemporaryObject(factory, tests)
        verify(card !== null)
        submits.target = card
        cancels.target = card
        submits.clear()
        cancels.clear()
        waitForRendering(card)
    }
    function test_expanded_details_keyboard_scroll() {
        card.detailRows = Array(80).fill({text: "Long exact argument details"})
        card.detailsExpanded = true
        waitForRendering(card)
        var scroll = findChild(card, "detailsScroll")
        verify(scroll.contentHeight > scroll.height)
        scroll.forceActiveFocus()
        keyClick(Qt.Key_PageDown)
        verify(scroll.contentY > 0)
    }
    function test_optional_agent_context_and_icon_instruction() {
        compare(card.agentRows().length, 0)
        card.requestingProcess = {pid:123,start:456,program:"pkexec",agentContext:{agent:"Codex",session:"auth-ui",cwd:"/project",reason:"Install the reviewed change"}}
        compare(card.agentRows().length, 5)
        verify(card.agentRows()[0].text.indexOf("provided by the requesting application") !== -1)
        card.iconOnly = true
        card.status = "Touch your security key"
        verify(card.allDetails.some(function(row) { return row.text === "Authentication instruction: Touch your security key" }))
        card.requestingProcess = null
        compare(card.agentRows().length, 0)
    }
    function test_remote_touch_keeps_command_and_uses_icon() {
        var remote = createTemporaryObject(remoteFactory, tests)
        remote.payload = Object.assign({}, remote.payload, {phase:"touch", expiresInSeconds:90})
        var shared = findChild(remote, "authCard")
        verify(shared.iconOnly)
        verify(shared.command.length > 0)
        compare(shared.showInput, false)
    }
    function test_remote_v4_touch_uses_generic_text() {
        var remote = createTemporaryObject(remoteFactory, tests)
        var v4 = Object.assign({}, remote.payload, {keyLabel:"", keyLabels:["0406","0407"], expiresInSeconds:90})
        remote.payload = Object.assign({}, v4, {phase:"pin"})
        var shared = findChild(remote, "authCard")
        compare(shared.promptLabel, "Seat approval security-key PIN")
        remote.payload = Object.assign({}, v4, {phase:"touch"})
        verify(shared.iconOnly)
        verify(shared.command.length > 0)
        compare(shared.status, "Touch your security key")
        compare(shared.showInput, false)
        verify(shared.allDetails.some(function(row) { return row.text === "Allowed keys: 0406, 0407" }))
    }
    function test_requester_summary_uses_process_identity() {
        card.requestKind = "pkexec"
        card.requestingProcess = {pid:123,start:456,program:"pkexec",requester:"codex (pid 789) in codex",agentContext:{agent:"Unverified name"}}
        compare(card.summary, "Codex · pkexec")
        card.requestingProcess = null
        card.title = "Manage system service or unit files"
        compare(card.summary, "Manage system service or unit files")
        card.title = "   "
        compare(card.summary, "Authorize")
        card.title = "Manage system service or unit files"
        card.requestingProcess = {reportedBy: "Laptop"}
        compare(card.summary, "Manage system service or unit files")
        card.requestingProcess = {pid:123,start:456,program:"pkexec",requester:"codex (pid 789) in codex"}
        compare(card.summary, "Codex · pkexec")
        var small = card.implicitWidth
        card.detailsExpanded = true
        verify(card.implicitWidth > small)
        waitForRendering(card)
        verify(card.implicitHeight > card.compactHeight)
    }
    function test_remote_process_provenance_is_separate_from_agent_context() {
        card.requestingProcess = {pid:321,start:654,program:"ssh-seat-remote",requester:"Laptop",reportedBy:"Laptop",source:"Reported by Laptop",agentContext:{agent:"Codex",session:"remote test"}}
        var rows = card.processRows()
        compare(rows[0].text, "Remote job process: ssh-seat-remote (PID 321)")
        verify(rows.some(function(row) { return row.text === "Reported by: Laptop" }))
        verify(!rows.some(function(row) { return row.text === "Process details source: Reported by Laptop" }))
        verify(!rows.some(function(row) { return row.text === "Started by: Laptop" }))
        verify(card.agentRows()[0].text.indexOf("provided by the requesting application") !== -1)
    }
    function test_agent_context_can_exist_without_remote_pid() {
        card.requestingProcess = {reportedBy:"Laptop",agentContext:{agent:"Codex"}}
        compare(card.agentRows().length, 2)
        verify(card.processRows().some(function(row) { return row.text === "Reported by: Laptop" }))
        card.input.forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(submits.count, 1)
    }
    function test_guard_blocks_details_button() {
        var button = findChild(card, "detailsToggle")
        card.inputGuard = true
        mouseClick(button)
        compare(card.detailsExpanded, false)
        button.forceActiveFocus()
        keyClick(Qt.Key_Space)
        compare(card.detailsExpanded, false)
        card.inputGuard = false
        mouseClick(button)
        compare(card.detailsExpanded, true)
    }
    function test_inline_details_preserve_input_and_keyboard_submission() {
        var original = card.compactHeight
        card.input.text = "fixture-only"
        card.toggleDetails()
        compare(card.anchorHeight, original)
        verify(card.input.visible)
        card.input.forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(submits.count, 1)
        keyClick(Qt.Key_Escape)
        compare(cancels.count, 1)
    }
    function test_details_keyboard() {
        compare(card.detailsExpanded, false)
        var toggle = findChild(card, "detailsToggle")
        verify(toggle !== null)
        toggle.forceActiveFocus()
        keyClick(Qt.Key_Space)
        compare(card.detailsExpanded, true)
        keyClick(Qt.Key_Return)
        compare(card.detailsExpanded, false)
        compare(submits.count, 0)
        keyClick(Qt.Key_Escape)
        compare(cancels.count, 1)
    }
    function test_new_request_clears_secret_and_details() {
        card.input.text = "fixture-not-a-real-pin"
        card.detailsExpanded = true
        card.requestIdentity = "second"
        compare(card.input.text, "")
        compare(card.detailsExpanded, false)
    }
    function test_masked_input_and_accessible_name() {
        compare(card.input.echoMode, TextInput.Password)
        compare(card.input.Accessible.name, "PIN for key 0407")
        card.secret = false
        compare(card.input.echoMode, TextInput.Normal)
    }
    function test_submit_guard_and_preview() {
        card.input.text = "fixture"
        card.input.forceActiveFocus()
        card.inputGuard = true
        keyClick(Qt.Key_Return)
        compare(submits.count, 0)
        card.inputGuard = false
        card.preview = true
        keyClick(Qt.Key_Return)
        compare(submits.count, 0)
        card.preview = false
        keyClick(Qt.Key_Return)
        compare(submits.count, 1)
    }
    function test_long_command_keyboard_scroll() {
        card.command = Array(160).fill("one-long-argument").join("\n")
        waitForRendering(card)
        var scroll = findChild(card, "commandScroll")
        verify(scroll.contentHeight > scroll.height)
        scroll.forceActiveFocus()
        keyClick(Qt.Key_PageDown)
        verify(scroll.contentY > 0)
        verify(card.scrollCommandToEnd())
    }
    function test_keyboard_submission_requires_submit_on_enter() {
        card.showInput = false
        card.submitOnEnter = false
        card.focusTarget.forceActiveFocus()
        keyClick(Qt.Key_Return)
        compare(submits.count, 0)
        compare(findChild(card, "submitButton"), null)
        compare(findChild(card, "cancelButton"), null)
        card.submitOnEnter = true
        keyClick(Qt.Key_Return)
        compare(submits.count, 1)
    }
    function test_remote_expiry_disables_and_clears_pin() {
        var remote = createTemporaryObject(remoteFactory, tests)
        verify(remote !== null)
        remote.pinInput.text = "fixture-only"
        remote.focusInput()
        cancels.target = remote
        verify(remote.canApprove)
        tryCompare(remote, "pinPhase", false, 2000)
        compare(remote.presentation.phase, "expired")
        compare(remote.pinInput.text, "")
        verify(!remote.canApprove)
        keyClick(Qt.Key_Escape)
        compare(cancels.count, 1)
    }
    function test_remote_touch_keeps_cancel_available_after_pin_submission() {
        var remote = createTemporaryObject(remoteFactory, tests)
        verify(remote !== null)
        remote.payload = Object.assign({}, remote.payload, {expiresInSeconds:90})
        remote.pinInput.text = "fixture-only"
        remote.submit()
        compare(remote.pinInput.text, "")

        remote.payload = Object.assign({}, remote.payload, {phase:"touch"})
        waitForRendering(remote)
        verify(!remote.canApprove)
        verify(remote.canCancel)
        cancels.target = remote
        remote.focusInput()
        keyClick(Qt.Key_Escape)
        compare(cancels.count, 1)
    }
    function test_remote_close_clears_pin_without_binding_errors() {
        failOnWarning(/TypeError/)
        var remote = createTemporaryObject(remoteFactory, tests)
        verify(remote !== null)
        var firstPayload = Object.assign({}, remote.payload, {expiresInSeconds:90})
        remote.payload = firstPayload
        remote.pinInput.text = "fixture-only"
        verify(remote.canApprove)

        remote.payload = ({})
        waitForRendering(remote)
        compare(remote.canApprove, false)
        compare(remote.canCancel, false)
        compare(remote.pinInput.text, "")

        remote.payload = Object.assign({}, firstPayload,
            {requestId:"fedcba9876543210fedcba9876543210"})
        waitForRendering(remote)
        verify(remote.canApprove)
        compare(remote.pinInput.text, "")
        compare(remote.lastRequestId, "fedcba9876543210fedcba9876543210")
    }
    function test_unknown_details_are_not_invented() {
        card.detailsExpanded = true
        var detail = findChild(card, "detailRow0")
        verify(detail !== null)
        compare(detail.text, "Requesting process: Unavailable")
    }
}
