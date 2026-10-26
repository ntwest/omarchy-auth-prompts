#include "seat_hardware_signer.hpp"

#include "root_seat_admission_controller.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <string_view>
#include <sys/poll.h>
#include <sys/types.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;
namespace {

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

class Guard final : public privilege::SeatHardwareApprovalGuard {
  public:
    [[nodiscard]] auto check() const -> privilege::Result<void> override {
        ++checks;
        return checks <= allow_checks
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::cancelled}};
    }
    mutable unsigned int checks{};
    unsigned int allow_checks{1'000U};
};

// A subprocess fixture, never an authenticator. It checks the actual dedicated descriptor
// protocol and the sterile environment before returning a recognisable response.
[[nodiscard]] auto child(const int count, char *const *arguments) -> int {
    if (count != 13 || std::string_view{arguments[1]} != "--purpose" ||
        std::string_view{arguments[2]} != "approval-v2" ||
        std::string_view{arguments[3]} != "--handle" ||
        std::string_view{arguments[5]} != "--provider" ||
        std::string_view{arguments[6]} != "builtin" ||
        std::string_view{arguments[7]} != "--admission-fd" ||
        std::string_view{arguments[8]} != "3" || std::string_view{arguments[9]} != "--pin-fd" ||
        std::string_view{arguments[10]} != "4" ||
        std::string_view{arguments[11]} != "--diagnostic-fd" ||
        std::string_view{arguments[12]} != "5" || ::getenv("HOME") != nullptr ||
        ::getenv("SSH_AUTH_SOCK") != nullptr || ::getenv("SSH_SK_HELPER") == nullptr ||
        std::string_view{::getenv("SSH_SK_HELPER")} != "/usr/lib/ssh/ssh-sk-helper") {
        return 64;
    }
    char admission{};
    std::array<char, 32U> pin{};
    std::array<char, 64U> record{};
    if (::read(3, &admission, 1U) != 1 || admission != 'A' ||
        ::read(4, pin.data(), pin.size()) != 6 || std::string_view{pin.data(), 6U} != "123456" ||
        ::read(STDIN_FILENO, record.data(), record.size()) != 4 ||
        std::string_view{record.data(), 4U} != "PAP2") {
        return 65;
    }
    const std::string_view mode{arguments[4]};
    constexpr std::string_view diagnostic{"provider diagnostic"};
    if (::write(STDERR_FILENO, diagnostic.data(), diagnostic.size()) !=
        static_cast<ssize_t>(diagnostic.size())) {
        return 66;
    }
    if (mode == "stall") {
        static_cast<void>(::poll(nullptr, 0U, 10'000));
    }
    if (mode == "refuse") {
        constexpr std::array<char, 9U> diagnostic_record{'P',  'H',  'D',  '\x01', '\x07',
                                                         '\0', '\0', '\0', '\x01'};
        if (::write(5, diagnostic_record.data(), diagnostic_record.size()) !=
            static_cast<ssize_t>(diagnostic_record.size())) {
            return 67;
        }
        return 1;
    }
    if (mode == "oversized") {
        const std::array<char, 1'024U> chunk{};
        for (unsigned int index{}; index < 70U; ++index) {
            if (::write(STDOUT_FILENO, chunk.data(), chunk.size()) !=
                static_cast<ssize_t>(chunk.size())) {
                return 1;
            }
        }
        return 0;
    }
    constexpr std::string_view signature{"fixture-signature"};
    return ::write(STDOUT_FILENO, signature.data(), signature.size()) ==
                   static_cast<ssize_t>(signature.size())
               ? 0
               : 1;
}

[[nodiscard]] auto tests(const std::filesystem::path &executable) -> bool {
    const Guard guard;
    const auto success = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "fixture", bytes("PAP2"), bytes("123456"), guard, std::chrono::seconds{1});
    if (!check(success.has_value() && *success == bytes("fixture-signature"),
               "PAP2, PIN, admission and purpose travel through separate descriptors")) {
        return false;
    }
    for (const std::string_view mode : {"refuse", "oversized", "stall"}) {
        const Guard refusal_guard;
        const auto started = std::chrono::steady_clock::now();
        const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
            executable, mode, bytes("PAP2"), bytes("123456"), refusal_guard,
            std::chrono::milliseconds{100});
        if (!check(!result.has_value() &&
                       std::chrono::steady_clock::now() - started < std::chrono::seconds{2},
                   "refusal, oversized output and deadline terminate the helper")) {
            return false;
        }
    }
    Guard cancelled;
    cancelled.allow_checks = 2U;
    const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "stall", bytes("PAP2"), bytes("123456"), cancelled, std::chrono::seconds{5});
    return check(!result.has_value() && result.error() == privilege::Error::cancelled,
                 "live cancellation stops pending hardware before its normal deadline");
}

[[nodiscard]] auto closed_stdin_keeps_stderr_private(const std::filesystem::path &executable)
    -> bool {
    const int saved = ::fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 30);
    if (saved < 0 || ::close(STDIN_FILENO) != 0) {
        return false;
    }
    const Guard guard;
    const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "fixture", bytes("PAP2"), bytes("123456"), guard, std::chrono::seconds{1});
    const bool restored = ::dup2(saved, STDIN_FILENO) == STDIN_FILENO;
    static_cast<void>(::close(saved));
    return check(restored && result.has_value() && *result == bytes("fixture-signature"),
                 "closed standard input cannot replace the helper's private stderr sink");
}

} // namespace

int main(int count, char *const *arguments) {
    return count > 1
               ? child(count, arguments)
               : (tests(arguments[0]) && closed_stdin_keeps_stderr_private(arguments[0]) ? 0 : 1);
}
