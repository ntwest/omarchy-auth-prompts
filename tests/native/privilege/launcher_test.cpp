#include "launcher.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {
auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

auto bytes(const char *text) -> privilege::Bytes {
    privilege::Bytes result;
    while (*text != '\0') {
        result.push_back(static_cast<std::byte>(*text));
        ++text;
    }
    return result;
}

auto valid_invocation() -> privilege::Invocation {
    privilege::Invocation invocation;
    invocation.argv = {bytes("/usr/bin/id"), bytes("-u")};
    invocation.executable.path = bytes("/usr/bin/id");
    invocation.working_directory = bytes("/");
    invocation.environment_policy.digest.assign(32U, std::byte{0x42});
    invocation.output_recipient.machine.pinned_key = bytes("fixture-key");
    invocation.output_recipient.uid = 1000U;
    return invocation;
}
} // namespace

auto main() -> int {
    bool valid = true;
    const privilege::Challenge unsigned_challenge{};
    const privilege::Route unsigned_route{};
    const auto unsigned_receipt = privilege::OfflineApprovalVerifier::verify(
        unsigned_challenge, {}, {}, unsigned_route, std::chrono::steady_clock::now());
    valid = check(!unsigned_receipt.has_value(), "unsigned approval rejected") && valid;
    auto invocation = valid_invocation();
    valid =
        check(privilege::validate_invocation_form(invocation).has_value(), "valid invocation") &&
        valid;

    invocation.executable.path = bytes("usr/bin/id");
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "relative path") &&
            valid;

    invocation = valid_invocation();
    invocation.argv.front() = bytes("/usr/bin/other");
    valid =
        check(!privilege::validate_invocation_form(invocation).has_value(), "argv path mismatch") &&
        valid;

    invocation = valid_invocation();
    invocation.working_directory = bytes("/tmp");
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "non-root cwd") &&
            valid;

    invocation = valid_invocation();
    invocation.argv.emplace_back(privilege::Limits::maximum_argument_bytes + 1U, std::byte{'x'});
    valid =
        check(!privilege::validate_invocation_form(invocation).has_value(), "oversized argument") &&
        valid;

    invocation = valid_invocation();
    invocation.argv[1].push_back(std::byte{0});
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "NUL argument") &&
            valid;

    const auto trusted = privilege::measure_executable_identity(
        bytes("/usr/bin/id"), static_cast<privilege::UserId>(::getuid()));
    valid = check(trusted.has_value() && !trusted->file_identity.empty(), "trusted executable") &&
            valid;

    const std::filesystem::path writable = std::filesystem::temp_directory_path() /
                                           ("privilege-admission-" + std::to_string(::getpid()));
    {
        std::ofstream output{writable};
        output << "test";
    }
    const auto refused = privilege::measure_executable_identity(
        bytes(writable.c_str()), static_cast<privilege::UserId>(::getuid()));
    valid = check(!refused.has_value(), "requester writable path") && valid;
    std::filesystem::remove(writable);

    const auto now = std::chrono::steady_clock::time_point{std::chrono::seconds{10'000}};
    const auto scope = now + std::chrono::seconds{100};
    const auto route = now + std::chrono::seconds{500};
    const auto deadline = privilege::derive_target_deadline(now, scope.time_since_epoch(), route,
                                                            std::chrono::seconds{120});
    valid = check(deadline.has_value() && *deadline == scope, "absolute uptime over 600 seconds") &&
            valid;
    const auto short_route = privilege::derive_target_deadline(
        now, (now + std::chrono::seconds{300}).time_since_epoch(), now + std::chrono::seconds{45},
        std::chrono::seconds{120});
    valid = check(short_route.has_value() && *short_route == now + std::chrono::seconds{45},
                  "shorter route expiry") &&
            valid;
    const auto configured = privilege::derive_target_deadline(
        now, (now + std::chrono::seconds{500}).time_since_epoch(), now + std::chrono::seconds{500},
        std::chrono::seconds{300});
    valid = check(configured.has_value() && *configured == now + std::chrono::seconds{300},
                  "configured pending approval timeout") &&
            valid;
    const auto zero_policy = privilege::derive_target_deadline(now, scope.time_since_epoch(), route,
                                                               std::chrono::nanoseconds{0});
    valid = check(!zero_policy.has_value(), "zero pending timeout") && valid;
    const auto excessive_policy = privilege::derive_target_deadline(
        now, scope.time_since_epoch(), route, std::chrono::seconds{601});
    valid = check(!excessive_policy.has_value(), "pending timeout above cap") && valid;
    const auto expired = privilege::derive_target_deadline(
        now, (now - std::chrono::nanoseconds{1}).time_since_epoch(), route,
        std::chrono::seconds{120});
    valid = check(!expired.has_value(), "expired absolute scope") && valid;
    return valid ? 0 : 1;
}
