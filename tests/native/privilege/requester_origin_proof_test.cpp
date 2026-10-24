#include "broker.hpp"
#include "protocol.hpp"
#include "requester_origin_proof.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool value, const std::string_view label) -> bool {
    if (!value) {
        std::cerr << "failed: " << label << '\n';
    }
    return value;
}

constexpr privilege::UserId requester_uid{1000U};

class HeldPeer final {
  public:
    HeldPeer(privilege::KernelPeer peer, const int release,
             const decltype(::getpid()) child) noexcept
        : peer_{std::move(peer)}, release_{release}, child_{child} {}
    HeldPeer(const HeldPeer &) = delete;
    auto operator=(const HeldPeer &) -> HeldPeer & = delete;
    HeldPeer(HeldPeer &&) = delete;
    auto operator=(HeldPeer &&) -> HeldPeer & = delete;
    ~HeldPeer() {
        const std::byte permit{1};
        (void)::write(release_, &permit, 1U);
        (void)::close(release_);
        (void)::waitpid(child_, nullptr, 0);
    }
    [[nodiscard]] auto peer() const noexcept -> const privilege::KernelPeer & { return peer_; }

  private:
    privilege::KernelPeer peer_;
    int release_;
    decltype(::getpid()) child_;
};

class FixtureSigner final : public privilege::OriginProofSigner {
  public:
    [[nodiscard]] auto sign_origin(const privilege::PolicyGeneration policy_generation,
                                   const privilege::OriginAttestation &attestation) const
        -> privilege::Result<privilege::Bytes> override {
        const auto record = privilege::encode_origin_attestation_record(attestation);
        if (policy_generation != 9U || !record.has_value() || !attestation.signature.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        ++sign_calls_;
        return signature();
    }
    [[nodiscard]] auto verify_origin(const privilege::PolicyGeneration policy_generation,
                                     const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView provided) const
        -> privilege::Result<void> override {
        if (policy_generation != 9U || identity.pinned_key != requester_key() || record.empty() ||
            !std::ranges::equal(provided, signature())) {
            return std::unexpected{privilege::Error::denied};
        }
        ++verify_calls_;
        return {};
    }
    [[nodiscard]] static auto signature() -> privilege::Bytes {
        return {std::byte{'p'}, std::byte{'o'}, std::byte{'r'}};
    }
    [[nodiscard]] static auto requester_key() -> privilege::Bytes {
        return {std::byte{'r'}, std::byte{'e'}, std::byte{'q'}};
    }
    [[nodiscard]] auto calls() const noexcept -> unsigned int {
        return sign_calls_ + verify_calls_;
    }

  private:
    mutable unsigned int sign_calls_{};
    mutable unsigned int verify_calls_{};
};

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char value : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return result;
}

[[nodiscard]] auto id(const std::byte value) -> std::array<std::byte, 16> {
    std::array<std::byte, 16> result{};
    result.front() = value;
    return result;
}

[[nodiscard]] auto capture_peer() -> privilege::Result<std::unique_ptr<HeldPeer>> {
    std::array<int, 2> sockets{};
    std::array<int, 2> release{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const decltype(::getpid()) child = ::fork();
    if (child < 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    if (child == 0) {
        (void)::close(sockets[1]);
        (void)::close(release[1]);
        const bool demoted = ::setgid(requester_uid) == 0 && ::setuid(requester_uid) == 0;
        const std::byte marker{1};
        const bool sent = demoted && ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
        (void)::close(sockets[0]);
        std::byte permit{};
        const bool released = ::read(release[0], &permit, 1U) == 1;
        (void)::close(release[0]);
        _exit(sent && released ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    (void)::close(sockets[0]);
    (void)::close(release[0]);
    std::array<std::byte, 1> payload{};
    auto captured = privilege::KernelPeer::receive(sockets[1], payload);
    (void)::close(sockets[1]);
    if (!captured.has_value() || captured->second != 1U || payload.front() != std::byte{1}) {
        const std::byte permit{1};
        (void)::write(release[1], &permit, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{privilege::Error::unavailable};
    }
    return std::make_unique<HeldPeer>(std::move(captured->first), release[1], child);
}

[[nodiscard]] auto policy() -> privilege::Result<privilege::RootPolicy> {
    const privilege::BrokerLimits limits;
    privilege::RootPolicyConfiguration configuration{
        .boot_identity = {.value = bytes("requester-boot")},
        .profile = {.value = bytes("profile")},
        .policy_generation = 9U,
        .limits = limits,
        .routes = {},
        .displayed_keys = {},
    };
    privilege::Route route{
        .id = {.value = id(std::byte{2})},
        .profile = configuration.profile,
        .requester = {.pinned_key = FixtureSigner::requester_key()},
        .target = {.pinned_key = bytes("target")},
        .seat = {.pinned_key = bytes("seat")},
        .selected_key = {.value = bytes("key")},
        .policy_generation = configuration.policy_generation,
        .remaining_lifetime = std::chrono::seconds{5},
    };
    configuration.routes.push_back({
        .route = std::move(route),
        .requester_broker = {.pinned_key = FixtureSigner::requester_key()},
        .target_broker = {.pinned_key = bytes("target")},
        .seat_broker = {.pinned_key = bytes("seat-broker")},
        .allowed_keys = {{.value = bytes("key")}},
        .caller_uids = {requester_uid},
        .administrator_uids = {1U},
    });
    return privilege::RootPolicy::create(std::move(configuration));
}

class FixturePolicySource final : public privilege::OriginProofPolicySource {
  public:
    [[nodiscard]] auto load_current() const -> privilege::Result<privilege::RootPolicy> override {
        return policy();
    }
};

[[nodiscard]] auto target_nonce() -> privilege::Nonce {
    privilege::Nonce result{};
    result.value.front() = std::byte{4};
    return result;
}

[[nodiscard]] auto notice() -> privilege::OriginPreflightNotice {
    privilege::OriginPreflightNotice result{
        .request_id = {.value = id(std::byte{1})},
        .route_id = {.value = id(std::byte{2})},
        .target_nonce = target_nonce(),
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{5})},
        .target_policy_generation = 9U,
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{6})},
    };
    return result;
}

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/true")},
        .executable =
            {
                .path = bytes("/usr/bin/true"),
                .file_identity = bytes("fixture-file"),
            },
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("fixture-environment")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient =
            {
                .machine = {.pinned_key = bytes("output")},
                .uid = requester_uid,
            },
    };
}

[[nodiscard]] auto root_case() -> bool {
    const std::filesystem::path parent{"/var/lib/omarchy-privilege-lab"};
    if (::mkdir(parent.c_str(), 0700) != 0 && !std::filesystem::is_directory(parent)) {
        return false;
    }
    const auto directory = parent / ("requester-origin-proof-" + std::to_string(::getpid()));
    if (::mkdir(directory.c_str(), 0700) != 0) {
        return false;
    }
    const auto cleanup = [&directory] {
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    };
    const auto captured = capture_peer();
    const auto store = privilege::RequesterSubmissionStore::open(directory);
    if (!check(captured.has_value(), "root peer captured") ||
        !check(store.has_value(), "root submission store opened")) {
        cleanup();
        return false;
    }
    FixtureSigner signer;
    FixturePolicySource policy_source;
    const auto service =
        privilege::RequesterOriginProofService::create(**store, policy_source, signer);
    if (!check(service.has_value(), "root POR service created")) {
        cleanup();
        return false;
    }
    auto malformed = notice();
    malformed.target_boot_identity.value = privilege::Bytes(31U, std::byte{5});
    const auto malformed_refused =
        (*service)->submit_and_issue((*captured)->peer(), malformed, invocation());
    // This binary does not create a root-owned route scope. A captured process alone must never
    // reach the signer. The positive path belongs to the authority guest, which creates the
    // enrolled remote scope before calling this inactive service.
    auto request = notice();
    const auto digest = privilege::invocation_digest(invocation());
    if (!digest.has_value()) {
        cleanup();
        return false;
    }
    request.invocation_digest = *digest;
    const auto refused = (*service)->submit_and_issue((*captured)->peer(), request, invocation());
    auto changed_generation = request;
    changed_generation.request_id.value.back() = std::byte{1};
    changed_generation.target_policy_generation = 10U;
    const auto generation_refused =
        (*service)->submit_and_issue((*captured)->peer(), changed_generation, invocation());
    const auto admission = (*store)->lookup(request.request_id);
    const bool passed = check(!malformed_refused.has_value(), "malformed notice is refused") &&
                        check(!refused.has_value(), "unscoped caller is refused") &&
                        check(!generation_refused.has_value(),
                              "changed policy generation is refused before signing") &&
                        check(admission.has_value() && !admission->has_value(),
                              "refusal does not record an admission") &&
                        check(signer.calls() == 0U, "refusal does not open signer seam");
    cleanup();
    return passed;
}

[[nodiscard]] auto emit_guest_marker() -> bool {
    constexpr int marker_descriptor{3};
    constexpr std::string_view marker{
        "OMARCHY_PRIVILEGE_LAB requester_origin_proof_root_path passed\n"};
    struct stat metadata{};
    if (::fstat(marker_descriptor, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_nlink != 0 || (metadata.st_mode & 07777U) != 0600U) {
        return false;
    }
    std::size_t written{};
    while (written < marker.size()) {
        const auto count =
            ::write(marker_descriptor, marker.data() + written, marker.size() - written);
        if (count <= 0) {
            return false;
        }
        written += static_cast<std::size_t>(count);
    }
    return true;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        return ::geteuid() == 0 && root_case() && emit_guest_marker() ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc != 1) {
        return EXIT_FAILURE;
    }
    if (::geteuid() != 0) {
        return check(!privilege::RequesterOriginProofService::is_available_to_current_process(),
                     "unprivileged process cannot construct requester POR service")
                   ? EXIT_SUCCESS
                   : EXIT_FAILURE;
    }
    return root_case() ? EXIT_SUCCESS : EXIT_FAILURE;
}
