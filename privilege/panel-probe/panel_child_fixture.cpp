#include "panel_ipc.hpp"

#include <QByteArray>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QMetaObject>
#include <QObject>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickView>
#include <QString>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QtEnvironmentVariables>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace ipc = omarchy::panel_ipc;

namespace {
constexpr int child_socket{3};
constexpr std::string_view request_id_text{"42424242424242424242424242424242"};

[[nodiscard]] auto bytes(const QByteArray &value) -> ipc::Bytes {
    ipc::Bytes result;
    result.reserve(static_cast<std::size_t>(value.size()));
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto hex_id(const ipc::RequestId &id) -> QString {
    QByteArray raw;
    raw.reserve(16);
    for (const std::byte value : id) {
        raw.append(static_cast<char>(std::to_integer<unsigned char>(value)));
    }
    return QString::fromLatin1(raw.toHex());
}

[[nodiscard]] auto phase_text(const ipc::Phase phase) -> QString {
    switch (phase) {
    case ipc::Phase::approval:
        return QStringLiteral("approval");
    case ipc::Phase::pin:
        return QStringLiteral("pin");
    case ipc::Phase::retry:
        return QStringLiteral("retry");
    }
    return {};
}

[[nodiscard]] auto context(const std::string_view mode) -> QByteArray {
    QJsonArray command;
    QJsonArray executable;
    for (const char character : std::string_view{"/usr/bin/id"}) {
        executable.append(static_cast<int>(static_cast<unsigned char>(character)));
    }
    command.append(executable);
    command.append(QJsonArray{
        static_cast<int>('l'),
        static_cast<int>('a'),
        static_cast<int>('s'),
        static_cast<int>('t'),
    });
    const auto request_id = mode == "wrong-id" ? QStringLiteral("43424242424242424242424242424242")
                                               : QString::fromLatin1(request_id_text.data());
    const QJsonObject data{
        {QStringLiteral("phase"), QStringLiteral("pin")},
        {QStringLiteral("requestId"), request_id},
        {QStringLiteral("requester"), QStringLiteral("Main")},
        {QStringLiteral("target"), QStringLiteral("Basement")},
        {QStringLiteral("seat"), QStringLiteral("Laptop")},
        {QStringLiteral("requesterUser"), QStringLiteral("ntw")},
        {QStringLiteral("executionUser"), QStringLiteral("root")},
        {QStringLiteral("keyLabel"), QStringLiteral("0406")},
        {
            QStringLiteral("keyFingerprint"),
            QStringLiteral("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        },
        {QStringLiteral("expiresLabel"), QStringLiteral("within 90 seconds")},
        {QStringLiteral("argv"), command},
        {QStringLiteral("preview"), mode == "preview"},
    };
    return QJsonDocument{data}.toJson(QJsonDocument::Compact);
}

[[nodiscard]] auto inherit_socket(const int source) -> bool {
    if (source != child_socket && ::dup2(source, child_socket) != child_socket) {
        return false;
    }
    if (source != child_socket) {
        (void)::close(source);
    }
    const int flags = ::fcntl(child_socket, F_GETFD);
    return flags >= 0 && ::fcntl(child_socket, F_SETFD,
                                 static_cast<int>(static_cast<unsigned int>(flags) &
                                                  ~static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

[[nodiscard]] auto context_binds(const QByteArray &payload, const ipc::Request &request) -> bool {
    QJsonParseError parse_error{};
    const auto parsed = QJsonDocument::fromJson(payload, &parse_error);
    return parse_error.error == QJsonParseError::NoError && parsed.isObject() &&
           parsed.object().value(QStringLiteral("requestId")).toString() ==
               hex_id(request.request_id) &&
           parsed.object().value(QStringLiteral("phase")).toString() == phase_text(request.phase);
}

[[nodiscard]] auto view_matches_fixture(const QQuickView &view, const ipc::Request &request)
    -> bool {
    const auto *const root = view.rootObject();
    return view.status() == QQuickView::Ready && root != nullptr &&
           !root->property("details").isNull() &&
           root->property("heading").toString() ==
               QStringLiteral("Approve root command on Basement") &&
           root->property("requesterLabel").toString() ==
               QStringLiteral("Requested through Main") &&
           root->property("seatLabel").toString() ==
               QStringLiteral("Approve on Laptop · Key 0406") &&
           root->property("requestId").toString() == hex_id(request.request_id) &&
           root->property("expiryLabel").toString() ==
               QStringLiteral("Approval expires: within 90 seconds") &&
           root->property("selectedKey").toString() == QStringLiteral("0406") &&
           root->property("commandHeading").toString() == QStringLiteral("Command arguments") &&
           root->property("command").toString() ==
               QStringLiteral("0 [11 bytes]: /usr/bin/id\n1 [4 bytes]: last");
}

auto schedule_action(QQuickItem &root, const std::string_view mode) -> void {
    QTimer::singleShot(mode == "late" ? 2'300 : 20, &root, [&root, mode] {
        if (mode == "cancel") {
            (void)QMetaObject::invokeMethod(&root, "cancelApproval");
            return;
        }
        if (auto *const input = root.findChild<QObject *>(QStringLiteral("pinInput"));
            input != nullptr) {
            input->setProperty("text", QStringLiteral("1234"));
            (void)QMetaObject::invokeMethod(&root, "submitPin");
            if (mode == "double") {
                (void)QMetaObject::invokeMethod(&root, "cancelApproval");
            }
        }
    });
}

enum class DecisionResult { sent, expired, failed };

[[nodiscard]] auto send_selected(QQuickItem &root, const ipc::Request &request,
                                 const ipc::PinnedPeer &parent, const int maximum_wait_ms)
    -> DecisionResult {
    QElapsedTimer elapsed;
    elapsed.start();
    while (root.property("selectedDecision").toString().isEmpty() &&
           elapsed.elapsed() < maximum_wait_ms) {
        QCoreApplication::processEvents();
        const auto now = ipc::monotonic_ns();
        if (!now.has_value()) {
            return DecisionResult::failed;
        }
        if (*now >= request.deadline_ns) {
            return DecisionResult::expired;
        }
        QThread::msleep(2U);
    }
    const auto selected = root.property("selectedDecision").toString();
    if (selected != QStringLiteral("pin") && selected != QStringLiteral("cancel")) {
        return DecisionResult::failed;
    }
    const auto *const input = root.findChild<QObject *>(QStringLiteral("pinInput"));
    if (input == nullptr || !input->property("text").toString().isEmpty()) {
        return DecisionResult::failed;
    }
    ipc::Reply reply{.request_id = request.request_id, .kind = ipc::ReplyKind::cancel, .pin = {}};
    QByteArray pin;
    if (selected == QStringLiteral("pin")) {
        reply.kind = ipc::ReplyKind::pin;
        pin = root.property("submittedPin").toString().toUtf8();
        root.setProperty("submittedPin", QString{});
        reply.pin = bytes(pin);
    }
    pin.fill('\0');
    const auto sent = ipc::send_reply(child_socket, parent, reply, 1'000);
    std::ranges::fill(reply.pin, std::byte{});
    return sent.has_value() ? DecisionResult::sent : DecisionResult::failed;
}

[[nodiscard]] auto captured_before_expiry(QQuickView &view, const ipc::Request &request) -> bool {
    for (int attempt{}; attempt < 4; ++attempt) {
        QCoreApplication::processEvents();
        QThread::msleep(20U);
    }
    const QImage capture = view.grabWindow();
    const auto now = ipc::monotonic_ns();
    return !capture.isNull() && now.has_value() && *now < request.deadline_ns;
}

[[nodiscard]] auto child_main(int argc, char *argv[], const std::string_view mode) -> int {
    if (mode == "fd-leak") {
        const char *const fd_text = std::getenv("PANEL_TEST_LEAK_FD");
        int fd{};
        if (fd_text == nullptr ||
            std::from_chars(fd_text, fd_text + std::char_traits<char>::length(fd_text), fd).ec !=
                std::errc{} ||
            fd <= child_socket) {
            return 1;
        }
        errno = 0;
        if (::fcntl(fd, F_GETFD) != -1 || errno != EBADF) {
            return 1;
        }
    }
    if (!ipc::lock_down_process().has_value() ||
        !ipc::enable_peer_capture(child_socket).has_value()) {
        return 1;
    }
    auto parent = ipc::pin_peer(::getppid(), ::getuid());
    if (!parent.has_value()) {
        return 1;
    }
    auto request = ipc::receive_request(child_socket, *parent, 1'000);
    if (!request.has_value()) {
        return 1;
    }
    const QByteArray payload{
        // INVARIANT: std::byte stores JSON octets and QByteArray copies the bounded data.
        reinterpret_cast<const char *>(request->context.data()),
        static_cast<int>(request->context.size()),
    };
    if (!context_binds(payload, *request)) {
        return 1;
    }
    for (const char *const name :
         {"QML_IMPORT_PATH", "QML2_IMPORT_PATH", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH"}) {
        qunsetenv(name);
    }
    qputenv("QT_QPA_PLATFORM", QByteArray{"offscreen"});
    qputenv("QT_QPA_PLATFORMTHEME", QByteArray{"none"});
    qputenv("QML_DISABLE_DISK_CACHE", QByteArray{"1"});
    const QGuiApplication app{argc, argv};
    QQuickView view;
    view.setResizeMode(QQuickView::SizeRootObjectToView);
    view.engine()->setImportPathList({QStringLiteral("/usr/lib/qt6/qml")});
    view.setInitialProperties({
        {QStringLiteral("payloadJson"), QString::fromUtf8(payload)},
        {
            QStringLiteral("interactive"),
            true,
        },
    });
    view.setSource(QUrl{QStringLiteral("qrc:/panel/ApprovalCard.qml")});
    if (!view_matches_fixture(view, *request)) {
        return 1;
    }
    view.resize(540, 620);
    view.show();
    const bool displayed_before_expiry = mode != "late" || captured_before_expiry(view, *request);
    if (!displayed_before_expiry) {
        return 1;
    }
    if (mode == "die") {
        return 2;
    }
    auto *const root = view.rootObject();
    schedule_action(*root, mode);
    const auto decision = send_selected(*root, *request, *parent, mode == "late" ? 3'000 : 1'000);
    if (mode == "late") {
        return decision == DecisionResult::expired ? 42 : 1;
    }
    return decision == DecisionResult::sent ? 0 : 1;
}

[[nodiscard]] auto needs_parent_reap(const std::string_view mode, const bool passed) -> bool {
    return !passed || (mode != "pin" && mode != "double" && mode != "cancel" && mode != "fd-leak");
}

[[nodiscard]] auto leak_is_inheritable(const int leaked) -> bool {
    if (leaked <= child_socket) {
        return false;
    }
    const int flags = ::fcntl(leaked, F_GETFD);
    return flags >= 0 &&
           (static_cast<unsigned int>(flags) & static_cast<unsigned int>(FD_CLOEXEC)) == 0U;
}

[[nodiscard]] auto spawn_fixture_child(const std::array<int, 2> &sockets,
                                       const std::string_view mode, const int leaked) -> pid_t {
    const pid_t child = ::fork();
    if (child != 0) {
        return child;
    }
    (void)::close(sockets[0]);
    if (!inherit_socket(sockets[1])) {
        _exit(1);
    }
    std::string action{mode};
    char program[] = "/proc/self/exe";
    char child_flag[] = "--child";
    char *const arguments[]{program, child_flag, action.data(), nullptr};
    char path[] = "PATH=/usr/bin:/bin";
    char lang[] = "LANG=C";
    char qml[] = "QML_IMPORT_PATH=/tmp/hostile";
    char plugin[] = "QT_PLUGIN_PATH=/tmp/hostile";
    std::string leak_text = "PANEL_TEST_LEAK_FD=" + std::to_string(leaked);
    char *const environment[]{path, lang, qml, plugin, leak_text.data(), nullptr};
    if (::syscall(SYS_close_range, 4U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
        _exit(1);
    }
    (void)::execve(program, arguments, environment);
    _exit(1);
}

[[nodiscard]] auto reply_matches(const std::string_view mode, const ipc::Result<ipc::Reply> &reply)
    -> bool {
    if (mode == "pin" || mode == "double" || mode == "fd-leak") {
        return reply.has_value() && reply->kind == ipc::ReplyKind::pin &&
               reply->pin == bytes(QByteArray{"1234"});
    }
    if (mode == "cancel") {
        return reply.has_value() && reply->kind == ipc::ReplyKind::cancel && reply->pin.empty();
    }
    return !reply.has_value();
}

[[nodiscard]] auto exchange_fixture(const std::string_view mode, const int socket,
                                    const pid_t child) -> bool {
    auto peer = ipc::pin_peer(child, ::getuid());
    auto now = ipc::monotonic_ns();
    if (!peer.has_value() || !now.has_value()) {
        return false;
    }
    ipc::Request request{};
    request.request_id.fill(std::byte{0x42});
    request.deadline_ns = *now + (mode == "late" ? 2'000'000'000U : 5'000'000'000U);
    request.phase = ipc::Phase::pin;
    request.context = bytes(context(mode));
    if (!ipc::send_request(socket, request).has_value()) {
        return false;
    }
    auto reply = ipc::receive_reply(socket, *peer, request, 1'000);
    const bool passed = reply_matches(mode, reply);
    if (reply.has_value()) {
        std::ranges::fill(reply->pin, std::byte{});
    }
    return passed;
}

[[nodiscard]] auto finish_fixture(const std::string_view mode, const pid_t child, const bool passed)
    -> bool {
    if (!needs_parent_reap(mode, passed)) {
        return passed;
    }
    int status{};
    const bool reaped = ::waitpid(child, &status, 0) == child;
    if (mode == "late") {
        // Linux wait status stores a normal exit code in the high byte and zero signal bits.
        return passed && reaped && status == 42 * 256;
    }
    return passed;
}

[[nodiscard]] auto parent_session(const std::string_view mode) -> bool {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    if (!ipc::enable_peer_capture(sockets[0]).has_value()) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return false;
    }
    const int leaked = mode == "fd-leak" ? ::open("/dev/null", O_RDONLY) : -1;
    if (mode == "fd-leak" && !leak_is_inheritable(leaked)) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        if (leaked >= 0) {
            (void)::close(leaked);
        }
        return false;
    }
    const pid_t child = spawn_fixture_child(sockets, mode, leaked);
    (void)::close(sockets[1]);
    if (leaked >= 0) {
        (void)::close(leaked);
    }
    if (child < 0) {
        (void)::close(sockets[0]);
        return false;
    }
    const bool passed = exchange_fixture(mode, sockets[0], child);
    (void)::close(sockets[0]);
    return finish_fixture(mode, child, passed);
}
} // namespace

auto main(const int argc, char *argv[]) -> int {
    if (argc == 3 && std::string_view{argv[1]} == "--child") {
        return child_main(argc, argv, argv[2]);
    }
    if (argc != 1 || !ipc::lock_down_process().has_value()) {
        return 1;
    }
    for (const auto mode :
         {"pin", "cancel", "double", "fd-leak", "wrong-id", "preview", "late", "die"}) {
        if (!parent_session(mode)) {
            std::cerr << "native panel child fixture failed: " << mode << '\n';
            return 1;
        }
    }
    return 0;
}
