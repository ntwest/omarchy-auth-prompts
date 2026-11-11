#include <QByteArray>
#include <QGuiApplication>
#include <QImage>
#include <QJsonDocument>
#include <QList>
#include <QMap>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickView>
#include <QString>
#include <QThread>
#include <QUrl>
#include <QVariant>
#include <QtEnvironmentVariables>

#include <algorithm>
#include <array>
#include <iostream>
#include <string>
#include <string_view>

namespace {
constexpr std::array<std::string_view, 8> phases{
    "approval", "pin", "touch", "queue", "wait", "retry", "cancelled", "failed",
};

auto listed_bytes(const std::string_view text) -> QList<QVariant> {
  QList<QVariant> result;
  for (const char character : text) {
    result.append(static_cast<int>(static_cast<unsigned char>(character)));
  }
  return result;
}

auto valid_phase(const std::string_view phase) -> bool {
  return std::ranges::any_of(
      phases, [phase](const auto value) { return value == phase; });
}

auto fixture(const QString &phase, const bool long_command)
    -> QMap<QString, QVariant> {
  QList<QVariant> argv;
  argv.append(QVariant::fromValue(listed_bytes("/usr/bin/pacman")));
  argv.append(QVariant::fromValue(listed_bytes("-Syu")));
  if (long_command) {
    const std::string long_argument(4096U, 'x');
    argv.append(QVariant::fromValue(listed_bytes(long_argument)));
    argv.append(QVariant::fromValue(listed_bytes(long_argument)));
  }
  argv.append(QVariant::fromValue(listed_bytes("last-argument")));
  return {
      {QStringLiteral("phase"), phase},
      {
          QStringLiteral("requestId"),
          QStringLiteral("0123456789abcdef0123456789abcdef"),
      },
      {QStringLiteral("requester"), QStringLiteral("Main")},
      {QStringLiteral("target"), QStringLiteral("Basement")},
      {QStringLiteral("seat"), QStringLiteral("Laptop")},
      {QStringLiteral("requesterUser"), QStringLiteral("ntw")},
      {QStringLiteral("executionUser"), QStringLiteral("root")},
      {QStringLiteral("keyLabel"), QStringLiteral("0407")},
      {
          QStringLiteral("keyFingerprint"),
          QStringLiteral("SHA256:Zu4xqFPW8D4nZh+bDX30Jvh7zZHDeGxiX3E9EQwRScw"),
      },
      {QStringLiteral("expiresLabel"), QStringLiteral("12:34 PM")},
      {QStringLiteral("argv"), argv},
      {QStringLiteral("preview"), true},
  };
}
} // namespace

auto main(int argc, char *argv[]) -> int {
  for (const char *const name : {
           "QML_IMPORT_PATH",
           "QML2_IMPORT_PATH",
           "QT_PLUGIN_PATH",
           "QT_QPA_PLATFORM_PLUGIN_PATH",
       }) {
    qunsetenv(name);
  }
  qputenv("QT_QPA_PLATFORM", QByteArray{"offscreen"});
  qputenv("QT_QPA_PLATFORMTHEME", QByteArray{"none"});
  const QGuiApplication app{argc, argv};
  const bool long_command = argc == 3 && std::string_view{argv[2]} == "--long";
  const bool capture_normal =
      argc == 4 && std::string_view{argv[2]} == "--capture";
  const bool capture_narrow = argc == 5 &&
                              std::string_view{argv[2]} == "--narrow" &&
                              std::string_view{argv[3]} == "--capture";
  if (argc < 2 || !valid_phase(argv[1]) ||
      !(argc == 2 || long_command || capture_normal || capture_narrow)) {
    std::cerr << "expected one approval phase\n";
    return 64;
  }
  QQuickView view;
  view.setResizeMode(QQuickView::SizeRootObjectToView);
  view.engine()->setImportPathList({QStringLiteral("/usr/lib/qt6/qml")});
  const auto encoded = QJsonDocument::fromVariant(
                           fixture(QString::fromUtf8(argv[1]), long_command))
                           .toJson(QJsonDocument::Compact);
  view.setInitialProperties(
      {{QStringLiteral("payloadJson"), QString::fromUtf8(encoded)}});
  view.setSource(QUrl{QStringLiteral("qrc:/panel/ApprovalCard.qml")});
  if (view.status() != QQuickView::Ready || view.rootObject() == nullptr) {
    std::cerr << "embedded panel failed to load\n";
    return 1;
  }
  view.resize(capture_narrow ? 360 : 540, 620);
  view.show();
  QGuiApplication::processEvents();
  if (capture_normal || capture_narrow) {
    for (int attempt = 0; attempt < 8; ++attempt) {
      QGuiApplication::processEvents();
      QThread::msleep(25U);
    }
    const QImage capture = view.grabWindow();
    const char *const path = capture_narrow ? argv[4] : argv[3];
    if (capture.isNull() || !capture.save(QString::fromUtf8(path), "PNG")) {
      std::cerr << "offscreen capture failed\n";
      return 1;
    }
  }
  const auto *const root = view.rootObject();
  const auto phase = root->property("phase").toString();
  const auto heading = root->property("heading").toString();
  const auto route = root->property("routeLabel").toString();
  const auto requester = root->property("requesterLabel").toString();
  const auto seat = root->property("seatLabel").toString();
  const auto expiry = root->property("expiryLabel").toString();
  const auto request_id = root->property("requestId").toString();
  const auto key = root->property("selectedKey").toString();
  const auto command = root->property("command").toString();
  const auto command_heading = root->property("commandHeading").toString();
  const auto input_allowed = root->property("allowInput").toBool();
  std::cout << "phase=" << phase.toStdString() << '\n'
            << "heading=" << heading.toStdString() << '\n'
            << "route=" << route.toStdString() << '\n'
            << "requester=" << requester.toStdString() << '\n'
            << "seat=" << seat.toStdString() << '\n'
            << "expiry=" << expiry.toStdString() << '\n'
            << "requestId=" << request_id.toStdString() << '\n'
            << "selectedKey=" << key.toStdString() << '\n'
            << "inputAllowed=" << (input_allowed ? "true" : "false") << '\n'
            << "commandLength=" << command.size() << '\n'
            << "commandHeading=" << command_heading.toStdString() << '\n'
            << "commandContainsLastArgument="
            << (command.contains(QStringLiteral("last-argument")) ? "true"
                                                                  : "false")
            << '\n';
  return 0;
}
