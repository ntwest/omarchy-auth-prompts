import QtQuick
FocusScope {
    property real compactHeight
    property real collapsedHeight
    property real anchorHeight
    property string title
    property string requestKind
    property string summary
    property string subtitle
    property string command
    property string description
    property string promptLabel
    property string status
    property bool iconOnly
    property string warning
    property string alertText
    property color alertColor
    property color alertTextColor
    property string inputIcon
    property var detailRows
    property var requestingProcess
    property string processUnavailableText
    property var allDetails
    property string requestIdentity
    property bool detailsExpanded
    property bool showInput
    property bool secret
    property bool inputGuard
    property bool inputReadOnly
    property bool submitEnabled
    property bool cancelEnabled
    property bool showSubmit
    property bool submitOnEnter
    property bool preview
    property bool previewTag
    property color cardBorder
    property int cardBorderWidth
    property bool error
    property bool dimIcon
    property bool blinkIcon
    property string icon
    property string submitLabel
    property string cancelLabel
    property color accent
    property color background
    property color foreground
    property color errorColor
    property string fontFamily
    property int padding
    property bool initialized
    property alias input: field
    property alias focusTarget: sink
    TextInput { id: field }
    Item { id: sink }
    signal submitRequested
    signal cancelRequested
    function focusInput() {}
}
