#include "seat_observation_verifier.hpp"

#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <linux/sched.h>
#include <memory>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>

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
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto seat_identity() -> privilege::MachineIdentity {
    privilege::Bytes result;
    result.reserve(51U);
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{11}});
    constexpr std::string_view algorithm{"ssh-ed25519"};
    for (const char character : algorithm) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{32}});
    result.insert(result.end(), 32U, std::byte{7});
    return {.pinned_key = std::move(result)};
}

[[nodiscard]] auto observation() -> privilege::SeatObservation {
    return {
        .context =
            {
                .request_id = {.value = filled<16U>(std::byte{1})},
                .route_id = {.value = filled<16U>(std::byte{2})},
                .target_preflight_nonce = {.value = filled<32U>(std::byte{3})},
                .seat_broker = seat_identity(),
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
            },
        .freshness_nonce = {.value = filled<32U>(std::byte{5})},
        .sequence = 1U,
        .state = privilege::SeatObservationState::unlocked,
    };
}

[[nodiscard]] auto boot_proof() -> privilege::SeatBootProof {
    return {
        .request_id = {.value = filled<16U>(std::byte{1})},
        .route_id = {.value = filled<16U>(std::byte{2})},
        .target_preflight_nonce = {.value = filled<32U>(std::byte{3})},
        .target_broker = seat_identity(),
        .target_route = seat_identity(),
        .seat_broker = seat_identity(),
        .seat_route = seat_identity(),
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{5})},
    };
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
    const auto adapter = privilege::RootSeatObservationVerifier::create(seat_identity());
    const auto result =
        adapter.has_value()
            ? (*adapter)->verify_seat_observation(
                  privilege::SeatObservationSignaturePurpose::seat_observation_v1, seat_identity(),
                  observation(), bytes("signature"))
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    return check(!adapter.has_value() && adapter.error() == privilege::Error::denied,
                 "nonroot caller cannot construct the root verifier") &&
           check(!result.has_value(), "nonroot caller cannot invoke verification");
}

[[nodiscard]] auto
boot_proof_verification_uses_dedicated_domain(const privilege::RootSeatObservationVerifier &adapter)
    -> bool {
    const auto proof_record = privilege::encode_seat_boot_proof_record(boot_proof());
    if (!proof_record.has_value()) {
        return false;
    }
    privilege::Bytes proof_signature{bytes("fixture-")};
    proof_signature.push_back(std::byte{0xB9});
    const auto suffix = bytes("-signature:");
    proof_signature.insert(proof_signature.end(), suffix.begin(), suffix.end());
    proof_signature.insert(proof_signature.end(), proof_record->begin(), proof_record->end());
    const auto verified = adapter.verify(seat_identity(), *proof_record, proof_signature);
    auto wrong_identity = seat_identity();
    wrong_identity.pinned_key.back() ^= std::byte{1};
    const auto wrong_issuer = adapter.verify(wrong_identity, *proof_record, proof_signature);
    auto bad_signature = proof_signature;
    bad_signature.back() ^= std::byte{1};
    const auto signature_rejected = adapter.verify(seat_identity(), *proof_record, bad_signature);
    auto malformed_proof = *proof_record;
    malformed_proof.push_back(std::byte{0});
    const auto malformed_rejected =
        adapter.verify(seat_identity(), malformed_proof, proof_signature);
    auto other_proof = boot_proof();
    other_proof.seat_broker.pinned_key.back() ^= std::byte{1};
    const auto other_record = privilege::encode_seat_boot_proof_record(other_proof);
    if (!other_record.has_value()) {
        return false;
    }
    privilege::Bytes other_signature{bytes("fixture-")};
    other_signature.push_back(std::byte{0xB9});
    other_signature.insert(other_signature.end(), suffix.begin(), suffix.end());
    other_signature.insert(other_signature.end(), other_record->begin(), other_record->end());
    const auto wrong_broker = adapter.verify(seat_identity(), *other_record, other_signature);
    return verified.has_value() && !wrong_issuer.has_value() &&
           wrong_issuer.error() == privilege::Error::denied && !signature_rejected.has_value() &&
           signature_rejected.error() == privilege::Error::denied &&
           !malformed_rejected.has_value() &&
           malformed_rejected.error() == privilege::Error::denied && !wrong_broker.has_value() &&
           wrong_broker.error() == privilege::Error::denied;
}

[[nodiscard]] auto adapter_uses_seat_observation_domain_in_isolated_root() -> bool {
    const std::filesystem::path root =
        std::filesystem::current_path() /
        ("seat-observation-verifier-fixture-" + std::to_string(::getpid()));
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
        constexpr std::string_view verifier =
            "#!/bin/python3\n"
            "import sys\n"
            "request = sys.stdin.buffer.read()\n"
            "purpose = sys.argv[sys.argv.index('--purpose') + 1]\n"
            "code = {'seat-observation-v1': b'\\xb6', 'seat-boot-proof-v1': "
            "b'\\xb9'}.get(purpose)\n"
            "if code is None or not request.startswith(b'PVRQ\\x01' + code):\n"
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
            "if offset != len(request) or signature != b'fixture-' + code + "
            "b'-signature:' + record:\n"
            "    sys.exit(64)\n"
            "if not record.startswith((b'SOB' if code == b'\\xb6' else b'SBP') + "
            "b'\\x01' + code):\n"
            "    sys.exit(64)\n"
            "sys.stdout.buffer.write(b'PVFY\\x01' + code + len(key).to_bytes(4, "
            "'big') + key + "
            "len(record).to_bytes(4, 'big') + record)\n";
        const bool files =
            write_text_file("/usr/libexec/omarchy-privilege/privilege-verify", verifier) &&
            ::chmod("/usr/libexec/omarchy-privilege/privilege-verify", 0755) == 0;
        const auto writable_ancestor =
            ::chmod("/usr/libexec", 0775) == 0
                ? privilege::RootSeatObservationVerifier::create(seat_identity())
                : privilege::Result<std::unique_ptr<privilege::RootSeatObservationVerifier>>{
                      std::unexpected{privilege::Error::unavailable}};
        const bool restored_ancestor = ::chmod("/usr/libexec", 0755) == 0;
        const auto adapter = privilege::RootSeatObservationVerifier::create(seat_identity());
        const auto value = observation();
        const auto record = privilege::encode_seat_observation_record(value);
        privilege::Bytes signature{bytes("fixture-")};
        signature.push_back(std::byte{0xB6});
        const auto suffix = bytes("-signature:");
        signature.insert(signature.end(), suffix.begin(), suffix.end());
        if (record.has_value()) {
            signature.insert(signature.end(), record->begin(), record->end());
        }
        const auto verified =
            adapter.has_value() && record.has_value()
                ? (*adapter)->verify_seat_observation(
                      privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                      seat_identity(), value, signature)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        auto changed = signature;
        changed.back() ^= std::byte{1};
        const auto modified =
            adapter.has_value()
                ? (*adapter)->verify_seat_observation(
                      privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                      seat_identity(), value, changed)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        auto wrong_identity = seat_identity();
        wrong_identity.pinned_key.back() ^= std::byte{1};
        const auto mismatched_identity =
            adapter.has_value()
                ? (*adapter)->verify_seat_observation(
                      privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                      wrong_identity, value, signature)
                : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
        const bool proof_verified =
            adapter.has_value() && boot_proof_verification_uses_dedicated_domain(**adapter);
        _exit(files && !writable_ancestor.has_value() &&
                      writable_ancestor.error() == privilege::Error::denied && restored_ancestor &&
                      adapter.has_value() && record.has_value() && verified.has_value() &&
                      !modified.has_value() && modified.error() == privilege::Error::denied &&
                      !mismatched_identity.has_value() &&
                      mismatched_identity.error() == privilege::Error::denied && proof_verified
                  ? 0
                  : 1);
    }
    int status{};
    const bool waited = child > 0 && ::waitpid(child, &status, 0) == child;
    std::error_code remove_error;
    std::filesystem::remove_all(root, remove_error);
    return waited && status == 0 && !remove_error;
}

[[nodiscard]] auto failed_pidfd_signal_uses_owned_pid_fallback() -> bool {
    const int child = ::fork();
    if (child == 0) {
        for (;;) {
            (void)::pause();
        }
    }
    if (child < 0) {
        return false;
    }
    privilege::seat_observation_verifier_terminate_for_test(-1, child);
    int status{};
    errno = 0;
    constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
    const int waited = ::waitpid(child, &status, do_not_block);
    return check(waited == -1 && errno == ECHILD,
                 "failed pidfd signal kills and reaps the owned child by PID");
}

} // namespace

auto main() -> int {
    return adapter_refuses_nonroot_caller() &&
                   adapter_uses_seat_observation_domain_in_isolated_root() &&
                   failed_pidfd_signal_uses_owned_pid_fallback()
               ? 0
               : 1;
}
