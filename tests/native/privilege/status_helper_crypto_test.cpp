#include "status_helper_crypto.hpp"

#include "seat_inbox_controller.hpp"
#include "status_session.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <linux/sched.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view message) -> bool {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto write_text_file(const std::filesystem::path &path,
                                   const std::string_view contents) -> bool {
    std::ofstream output{path};
    output << contents;
    return output.good();
}

[[nodiscard]] auto write_namespace_mapping(const char *const path, const unsigned long identifier)
    -> bool {
    return write_text_file(path, "0 " + std::to_string(identifier) + " 1\n");
}

[[nodiscard]] auto enter_isolated_root(const std::filesystem::path &root) -> bool {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0 || !write_text_file("/proc/self/setgroups", "deny\n") ||
        !write_namespace_mapping("/proc/self/uid_map", uid) ||
        !write_namespace_mapping("/proc/self/gid_map", gid) || ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0) {
        return false;
    }
    const std::filesystem::path bin = root / "bin";
    const std::filesystem::path dev = root / "dev";
    const std::filesystem::path null_device = dev / "null";
    const std::filesystem::path lib64 = root / "lib64";
    const std::filesystem::path usr = root / "usr";
    const std::filesystem::path usr_lib = usr / "lib";
    const std::filesystem::path helper_directory = usr / "libexec/omarchy-privilege";
    std::error_code error;
    std::filesystem::create_directories(helper_directory, error);
    std::filesystem::create_directory(dev, error);
    const bool setup_failed =
        error || !std::filesystem::create_directory(bin, error) || error ||
        !std::filesystem::create_directory(usr_lib, error) || error ||
        !write_text_file(null_device, "") || ::symlink("usr/lib", lib64.c_str()) != 0 ||
        ::mount("/usr/bin", bin.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/usr/lib", usr_lib.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::mount("/dev/null", null_device.c_str(), nullptr, MS_BIND, nullptr) != 0 ||
        ::chroot(root.c_str()) != 0 || ::chdir("/") != 0;
    return !setup_failed;
}

[[nodiscard]] auto adapter_refuses_nonroot_caller() -> bool {
    const auto adapter = privilege::StatusHelperCrypto::create(
        {.signing_key = "/var/lib/omarchy-privilege/target-status"});
    const auto result =
        adapter.has_value()
            ? (*adapter)->sign_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                      bytes("status-record"))
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::unavailable}};
    return check(adapter.has_value(), "absolute signing-key configuration is accepted") &&
           check(!result.has_value() && result.error() == privilege::Error::denied,
                 "nonroot caller cannot invoke the status helper");
}

[[nodiscard]] auto target_result_uses_distinct_domain(const privilege::StatusHelperCrypto &adapter,
                                                      const privilege::MachineIdentity &identity)
    -> bool {
    const privilege::TargetExecutionResult state{
        .operation = privilege::TargetExchangeOperation::cancel,
        .outcome =
            {
                .request_id = {.value = {std::byte{1}}},
                .route_id = {.value = {std::byte{2}}},
                .target_nonce = {.value = {std::byte{3}}},
                .challenge_digest = {.value = privilege::Bytes(32U, std::byte{4})},
                .outcome = privilege::NotStarted{},
            },
    };
    const auto signed_result = adapter.sign_target_result(state, identity);
    if (!signed_result.has_value() || signed_result->record.size() < 6U ||
        signed_result->record[5] != std::byte{0xB8} ||
        !adapter.verify_target_result(*signed_result, identity)) {
        return false;
    }
    const privilege::MachineIdentity wrong_identity{.pinned_key = bytes("other-broker-key")};
    const auto wrong_signer = adapter.verify_target_result(*signed_result, wrong_identity);
    const auto wrong_domain =
        adapter.verify_status(privilege::StatusSignaturePurpose::recovery_status_v1, identity,
                              signed_result->record, signed_result->signature);
    auto changed_result = *signed_result;
    changed_result.state.operation = privilege::TargetExchangeOperation::approve;
    const auto changed_operation = adapter.verify_target_result(changed_result, identity);
    changed_result = *signed_result;
    if (changed_result.signature.empty()) {
        return false;
    }
    changed_result.signature.back() ^= std::byte{1};
    const auto changed_signature = adapter.verify_target_result(changed_result, identity);
    return !wrong_signer.has_value() && wrong_signer.error() == privilege::Error::denied &&
           !wrong_domain.has_value() && wrong_domain.error() == privilege::Error::denied &&
           !changed_operation.has_value() &&
           changed_operation.error() == privilege::Error::denied &&
           !changed_signature.has_value() && changed_signature.error() == privilege::Error::denied;
}

[[nodiscard]] auto
target_admission_probe_uses_distinct_domain(const privilege::StatusHelperCrypto &adapter,
                                            const privilege::MachineIdentity &identity) -> bool {
    const privilege::TargetAdmissionProbe probe{
        .request_id = {.value = {std::byte{1}}},
        .route_id = {.value = {std::byte{2}}},
        .seat_nonce = {.value = std::array<std::byte, 32>{std::byte{3}}},
        .challenge_digest = {.value = privilege::Bytes(32U, std::byte{4})},
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{5})},
        .remaining_lifetime = std::chrono::seconds{9},
    };
    const auto started = std::chrono::steady_clock::now();
    const auto signed_probe = adapter.sign_target_admission_probe(probe, identity);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    if (!signed_probe.has_value() || signed_probe->record.size() != 140U ||
        signed_probe->record[3] != std::byte{1} ||
        !adapter.verify_target_admission_probe(*signed_probe, identity)) {
        return false;
    }
    privilege::SignedTargetExecutionResult wrong_result;
    wrong_result.record = signed_probe->record;
    wrong_result.signature = signed_probe->signature;
    wrong_result.signer = identity;
    const auto wrong_domain = adapter.verify_target_result(wrong_result, identity);
    auto changed = *signed_probe;
    changed.probe.seat_nonce.value[0] = std::byte{6};
    const auto changed_nonce = adapter.verify_target_admission_probe(changed, identity);
    return !wrong_domain.has_value() && wrong_domain.error() == privilege::Error::denied &&
           !changed_nonce.has_value() && changed_nonce.error() == privilege::Error::denied &&
           elapsed >= std::chrono::seconds{1} &&
           elapsed < privilege::StatusHelperCrypto::target_admission_signing_reserve();
}

[[nodiscard]] auto
seat_inbox_controller_uses_distinct_domain(const privilege::StatusHelperCrypto &adapter,
                                           const privilege::MachineIdentity &identity) -> bool {
    const privilege::SeatInboxControllerClaim claim{
        .route_id = {.value = {std::byte{1}}},
        .scope_id = {.value = {std::byte{2}}},
        .inbox_nonce = {.value = std::array<std::byte, 32U>{std::byte{3}}},
        .relay_nonce = {.value = std::array<std::byte, 32U>{std::byte{4}}},
        .selected_key = {.value = bytes("fixture-selected-key")},
        .common_generation = 7U,
        .requester_broker = {.pinned_key = bytes("fixture-requester-key")},
        .seat_broker = identity,
        .controller = {.uid = 1'000U, .pid = 42, .start_identity = 9U},
        .controller_executable_sha256 = std::array<std::byte, 32U>{std::byte{5}},
    };
    const auto record = privilege::encode_seat_inbox_controller_claim(claim);
    privilege::Bytes signature = bytes("fixture-seat-inbox-controller-v1-signature:");
    if (record.has_value()) {
        signature.insert(signature.end(), record->begin(), record->end());
    }
    const auto verified =
        record.has_value()
            ? adapter.verify_seat_inbox_controller_claim(*record, signature, identity)
            : privilege::Result<void>{std::unexpected{privilege::Error::invalid_input}};
    const privilege::MachineIdentity wrong_identity{.pinned_key = bytes("other-seat-key")};
    const auto wrong_identity_result =
        record.has_value()
            ? adapter.verify_seat_inbox_controller_claim(*record, signature, wrong_identity)
            : privilege::Result<void>{std::unexpected{privilege::Error::invalid_input}};
    if (!signature.empty()) {
        signature.back() ^= std::byte{1};
    }
    const auto changed_signature =
        record.has_value()
            ? adapter.verify_seat_inbox_controller_claim(*record, signature, identity)
            : privilege::Result<void>{std::unexpected{privilege::Error::invalid_input}};
    return record.has_value() && verified.has_value() && !wrong_identity_result.has_value() &&
           wrong_identity_result.error() == privilege::Error::denied &&
           !changed_signature.has_value() && changed_signature.error() == privilege::Error::denied;
}

[[nodiscard]] auto adapter_uses_status_domain_in_isolated_root() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() / ("status-helper-fixture-" + std::to_string(::getpid()));
    std::error_code create_error;
    if (!std::filesystem::create_directory(root, create_error) ||
        !write_text_file(root / ".nobackup", "")) {
        return false;
    }
    const int child = ::fork();
    if (child == 0) {
        if (!enter_isolated_root(root)) {
            _exit(1);
        }
        std::error_code error;
        const bool directories =
            std::filesystem::create_directories("/var/lib/omarchy-privilege", error) && !error;
        constexpr std::string_view signer =
            "#!/bin/sh\n"
            "[ \"$1\" = --purpose ] && [ \"$3\" = --key ] || exit 64\n"
            "[ \"$2\" = status ] || [ \"$2\" = target-exchange-result-v1 ] || [ \"$2\" = "
            "target-admission-probe-v1 ] || exit 64\n"
            "[ \"$2\" != target-admission-probe-v1 ] || /bin/sleep 1\n"
            "[ \"$4\" = /var/lib/omarchy-privilege/target-status ] || exit 64\n"
            "printf 'fixture-%s-signature:' \"$2\"; /bin/cat\n";
        constexpr std::string_view verifier =
            "#!/bin/python3\n"
            "import sys\n"
            "request = sys.stdin.buffer.read()\n"
            "purpose = {'status': 5, 'target-exchange-result-v1': 184, "
            "'target-admission-probe-v1': 186, 'seat-inbox-controller-v1': 187}.get(sys.argv[4])\n"
            "if purpose is None or not request.startswith(b'PVRQ\\x01' + bytes([purpose])):\n"
            "    sys.exit(64)\n"
            "offset = 6\n"
            "def field():\n"
            "    global offset\n"
            "    if offset + 4 > len(request):\n"
            "        sys.exit(64)\n"
            "    size = int.from_bytes(request[offset:offset + 4], 'big')\n"
            "    offset += 4\n"
            "    if offset + size > len(request):\n"
            "        sys.exit(64)\n"
            "    value = request[offset:offset + size]\n"
            "    offset += size\n"
            "    return value\n"
            "key = field()\n"
            "record = field()\n"
            "signature = field()\n"
            "if (purpose == 184 and not record.startswith(b'PTXR\\x01\\xb8')) or (purpose == 186 "
            "and not record.startswith(b'TAP\\x01')) or (purpose == 187 and not "
            "record.startswith(b'SIC\\x01\\xbb')):\n"
            "    sys.exit(64)\n"
            "if offset != len(request) or key != b'fixture-broker-key' or "
            "signature != b'fixture-' + sys.argv[4].encode() + b'-signature:' + record:\n"
            "    sys.exit(64)\n"
            "sys.stdout.buffer.write(b'PVFY\\x01' + bytes([purpose]) + "
            "len(key).to_bytes(4, 'big') + key + "
            "len(record).to_bytes(4, 'big') + record)\n";
        const bool files =
            directories && write_text_file("/var/lib/omarchy-privilege/target-status", "fixture") &&
            ::chmod("/var/lib/omarchy-privilege/target-status", 0600) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-broker-sign", signer) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-broker-sign", 0755) == 0 &&
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", verifier) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        const auto adapter = privilege::StatusHelperCrypto::create(
            {.signing_key = "/var/lib/omarchy-privilege/target-status"});
        const auto record = bytes("canonical-status-record");
        const auto signature =
            adapter.has_value() ? (*adapter)->sign_status(
                                      privilege::StatusSignaturePurpose::recovery_status_v1, record)
                                : privilege::Result<privilege::Bytes>{
                                      std::unexpected{privilege::Error::unavailable}};
        const privilege::MachineIdentity identity{.pinned_key = bytes("fixture-broker-key")};
        const auto verified =
            signature.has_value()
                ? (*adapter)->verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                            identity, record, *signature)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        auto changed = signature.value_or(privilege::Bytes{});
        if (!changed.empty()) {
            changed.back() ^= std::byte{1};
        }
        const auto modified =
            !changed.empty()
                ? (*adapter)->verify_status(privilege::StatusSignaturePurpose::recovery_status_v1,
                                            identity, record, changed)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        const bool target_result_valid =
            adapter.has_value() && target_result_uses_distinct_domain(**adapter, identity);
        const bool target_probe_valid =
            adapter.has_value() && target_admission_probe_uses_distinct_domain(**adapter, identity);
        const bool seat_inbox_controller_valid =
            adapter.has_value() && seat_inbox_controller_uses_distinct_domain(**adapter, identity);
        _exit(files && adapter.has_value() && signature.has_value() && verified.has_value() &&
                      !modified.has_value() && modified.error() == privilege::Error::denied &&
                      target_result_valid && target_probe_valid && seat_inbox_controller_valid
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

} // namespace

auto main() -> int {
    return adapter_refuses_nonroot_caller() && adapter_uses_status_domain_in_isolated_root() ? 0
                                                                                             : 1;
}
