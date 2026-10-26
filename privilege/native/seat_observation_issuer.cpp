#include "seat_observation_issuer.hpp"

#include "policy_image.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <limits>
#include <linux/sched.h>
#include <memory>
#include <optional>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

class KernelSeatBootIdentitySource final : public SeatBootIdentitySource {
  public:
    [[nodiscard]] auto current() const -> Result<BootIdentity> override {
        return current_boot_identity();
    }
};

[[nodiscard]] auto valid_boot(const BootIdentity &boot) -> bool {
    return boot.value.size() == 32U && std::ranges::any_of(boot.value, [](const std::byte value) {
               return value != std::byte{};
           });
}

constexpr char signer_path[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_helper_response_bytes = Limits::maximum_frame_bytes + 8'192U;

auto log_boot_issuer_failure(const char *const stage, const Error error) -> void {
    std::cerr << "root-seat boot-issuer stage=" << stage << " error=" << static_cast<int>(error)
              << '\n';
}

auto log_signer_failure(const bool boot_proof, const char *const stage, const Error error) -> void {
    if (boot_proof) {
        log_boot_issuer_failure(stage, error);
    }
}

using MonotonicClock = std::chrono::steady_clock;

[[nodiscard]] auto valid_broker_identity(const MachineIdentity &identity) noexcept -> bool {
    constexpr std::array<unsigned char, 11> ed25519_name{
        's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9',
    };
    if (identity.pinned_key.size() != 51U ||
        std::to_integer<unsigned char>(identity.pinned_key[0]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[1]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[2]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[3]) != ed25519_name.size() ||
        std::to_integer<unsigned char>(identity.pinned_key[15]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[16]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[17]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[18]) != 32U) {
        return false;
    }
    for (std::size_t index{}; index < ed25519_name.size(); ++index) {
        if (std::to_integer<unsigned char>(identity.pinned_key[4U + index]) !=
            ed25519_name[index]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    const std::filesystem::path parent = path.parent_path();
    if (!parent.is_absolute()) {
        return false;
    }
    int descriptor = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    for (const std::filesystem::path &component : parent.relative_path()) {
        const std::string name = component.string();
        const int child =
            ::openat(descriptor, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(descriptor);
        if (child < 0) {
            return false;
        }
        struct stat metadata{};
        const bool secure =
            ::fstat(child, &metadata) == 0 && S_ISDIR(metadata.st_mode) && metadata.st_uid == 0 &&
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
        if (!secure) {
            (void)::close(child);
            return false;
        }
        descriptor = child;
    }
    (void)::close(descriptor);
    return true;
}

[[nodiscard]] auto secure_root_file(const std::filesystem::path &path, const bool private_key)
    -> bool {
    struct stat metadata{};
    const bool base =
        path.is_absolute() && ::lstat(path.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_uid == 0 && secure_root_ancestors(path) &&
        (static_cast<unsigned int>(metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
    if (!base) {
        return false;
    }
    if (private_key) {
        return (static_cast<unsigned int>(metadata.st_mode) &
                (static_cast<unsigned int>(S_IRWXG) | static_cast<unsigned int>(S_IRWXO))) == 0U;
    }
    return (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
}

[[nodiscard]] auto milliseconds_until(const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    const auto remaining = deadline - MonotonicClock::now();
    if (remaining <= MonotonicClock::duration::zero()) {
        return std::nullopt;
    }
    const auto rounded = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    if (rounded.count() > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(rounded.count());
}

[[nodiscard]] auto wait_for_descriptor(const int descriptor, const short events,
                                       const MonotonicClock::time_point deadline) -> bool {
    for (;;) {
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return false;
        }
        pollfd ready{.fd = descriptor, .events = events, .revents = 0};
        const int polled = ::poll(&ready, 1U, *timeout);
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        return polled > 0;
    }
}

[[nodiscard]] auto write_all_until(const int descriptor, const ByteView contents,
                                   const MonotonicClock::time_point deadline) -> bool {
    std::size_t offset{};
    while (offset < contents.size()) {
        if (!wait_for_descriptor(descriptor, POLLOUT, deadline)) {
            return false;
        }
        const auto count = ::send(descriptor, contents.data() + offset, contents.size() - offset,
                                  MSG_NOSIGNAL | MSG_DONTWAIT);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto read_all_until(const int descriptor, const MonotonicClock::time_point deadline)
    -> Result<Bytes> {
    Bytes contents;
    std::array<std::byte, 4096> buffer{};
    for (;;) {
        if (!wait_for_descriptor(descriptor, POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            return contents;
        }
        const auto read_size = static_cast<std::size_t>(count);
        if (read_size > maximum_helper_response_bytes - contents.size()) {
            return std::unexpected{Error::unavailable};
        }
        contents.insert(contents.end(), buffer.begin(),
                        buffer.begin() + static_cast<std::ptrdiff_t>(count));
    }
}

[[nodiscard]] auto reap_child_until(const int child_pidfd, const int child,
                                    const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    for (;;) {
        int status{};
        constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
        const int waited = ::waitpid(child, &status, do_not_block);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        if (!wait_for_descriptor(child_pidfd, POLLIN, deadline)) {
            return std::nullopt;
        }
    }
}

auto kill_and_reap_without_pidfd(const int child) -> void {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    (void)::syscall(SYS_kill, child, kill_signal);
    int status{};
    for (;;) {
        if (::waitpid(child, &status, 0) >= 0 || errno != EINTR) {
            return;
        }
    }
}

auto terminate_and_reap(const int child_pidfd, const int child) -> void {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    (void)::syscall(SYS_pidfd_send_signal, child_pidfd, kill_signal, nullptr, 0U);
    if (!reap_child_until(child_pidfd, child, MonotonicClock::now() + cleanup_timeout)) {
        kill_and_reap_without_pidfd(child);
    }
}

[[nodiscard]] auto run_signer(const std::filesystem::path &private_key, const ByteView record,
                              const bool boot_proof) -> Result<Bytes> {
    const auto deadline = MonotonicClock::now() + helper_timeout;
    std::array<int, 2> stdin_pair{};
    std::array<int, 2> stdout_pipe{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stdin_pair.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    if (::pipe2(stdout_pipe.data(), O_CLOEXEC) != 0) {
        (void)::close(stdin_pair[0]);
        (void)::close(stdin_pair[1]);
        return std::unexpected{Error::unavailable};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    char purpose_option[] = "--purpose";
    char observation_purpose[] = "seat-observation-v1";
    char boot_proof_purpose[] = "seat-boot-proof-v1";
    char *const purpose = boot_proof ? boot_proof_purpose : observation_purpose;
    char key_option[] = "--key";
    std::string key_path = private_key.string();
    char *const arguments[]{
        executable, purpose_option, purpose, key_option, key_path.data(), nullptr,
    };
    char *const environment[]{nullptr};
    std::array<int, 1> child_pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    // INVARIANT: clone3 writes exactly one pidfd into the supplied int storage for CLONE_PIDFD.
    child_settings.pidfd = std::bit_cast<std::uintptr_t>(child_pidfd_storage.data());
    constexpr int child_exit_signal = 17; // SIGCHLD, checked by CMake for this target.
    child_settings.exit_signal = child_exit_signal;
    const long spawned = ::syscall(SYS_clone3, &child_settings, sizeof(child_settings));
    if (spawned == 0) {
        if (::dup2(stdin_pair[0], STDIN_FILENO) < 0 || ::dup2(stdout_pipe[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        const int null_descriptor = ::open("/dev/null", O_WRONLY);
        if (null_descriptor < 0 || ::dup2(null_descriptor, STDERR_FILENO) < 0 ||
            ::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
            _exit(127);
        }
        ::execve(signer_path, arguments, environment);
        _exit(127);
    }
    (void)::close(stdin_pair[0]);
    (void)::close(stdout_pipe[1]);
    if (spawned < 0) {
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        return std::unexpected{Error::unavailable};
    }
    if (spawned > std::numeric_limits<int>::max() || child_pidfd_storage.front() < 0) {
        if (spawned <= std::numeric_limits<int>::max()) {
            kill_and_reap_without_pidfd(static_cast<int>(spawned));
        }
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        return std::unexpected{Error::unavailable};
    }
    const int child = static_cast<int>(spawned);
    const int child_pidfd = child_pidfd_storage.front();
    const bool sent = write_all_until(stdin_pair[1], record, deadline);
    (void)::close(stdin_pair[1]);
    const auto output = sent ? read_all_until(stdout_pipe[0], deadline)
                             : Result<Bytes>{std::unexpected{Error::unavailable}};
    (void)::close(stdout_pipe[0]);
    const auto status =
        output.has_value() ? reap_child_until(child_pidfd, child, deadline) : std::nullopt;
    if (!output.has_value()) {
        terminate_and_reap(child_pidfd, child);
        (void)::close(child_pidfd);
        log_signer_failure(boot_proof, "helper_io", output.error());
        return std::unexpected{Error::unavailable};
    }
    if (!status.has_value()) {
        terminate_and_reap(child_pidfd, child);
        (void)::close(child_pidfd);
        log_signer_failure(boot_proof, "helper_wait", Error::unavailable);
        return std::unexpected{Error::unavailable};
    }
    (void)::close(child_pidfd);
    if (*status != 0) {
        log_signer_failure(boot_proof, "helper_status", Error::denied);
        return std::unexpected{Error::denied};
    }
    if (output->empty() || output->size() > Limits::maximum_frame_bytes) {
        log_signer_failure(boot_proof, "helper_response", Error::denied);
        return std::unexpected{Error::denied};
    }
    return output;
}

class FixedSeatObservationRecordSigner final : public SeatObservationRecordSigner {
  public:
    explicit FixedSeatObservationRecordSigner(std::filesystem::path private_key)
        : private_key_{std::move(private_key)} {}

    [[nodiscard]] auto sign_seat_observation_v1(const ByteView canonical_record)
        -> Result<Bytes> override {
        const auto decoded = decode_seat_observation_record(canonical_record);
        if (!decoded.has_value() || ::geteuid() != 0 || !secure_root_file(signer_path, false) ||
            !secure_root_file(private_key_, true)) {
            return std::unexpected{Error::denied};
        }
        const auto reencoded = encode_seat_observation_record(*decoded);
        if (!reencoded.has_value() || !std::ranges::equal(*reencoded, canonical_record)) {
            return std::unexpected{Error::denied};
        }
        return run_signer(private_key_, canonical_record, false);
    }

  private:
    std::filesystem::path private_key_;
};

class FixedSeatBootProofRecordSigner final : public SeatBootProofRecordSigner {
  public:
    explicit FixedSeatBootProofRecordSigner(std::filesystem::path private_key)
        : private_key_{std::move(private_key)} {}

    [[nodiscard]] auto sign_seat_boot_proof_v1(const ByteView canonical_record)
        -> Result<Bytes> override {
        const auto decoded = decode_seat_boot_proof_record(canonical_record);
        if (!decoded.has_value()) {
            log_boot_issuer_failure("signer_decode", decoded.error());
            return std::unexpected{Error::denied};
        }
        if (::geteuid() != 0 || !secure_root_file(signer_path, false) ||
            !secure_root_file(private_key_, true)) {
            log_boot_issuer_failure("signer_security", Error::denied);
            return std::unexpected{Error::denied};
        }
        const auto reencoded = encode_seat_boot_proof_record(*decoded);
        if (!reencoded.has_value() || !std::ranges::equal(*reencoded, canonical_record)) {
            const Error error = reencoded.has_value() ? Error::denied : reencoded.error();
            log_boot_issuer_failure("signer_canonical", error);
            return std::unexpected{Error::denied};
        }
        const auto signature = run_signer(private_key_, canonical_record, true);
        if (!signature.has_value()) {
            log_boot_issuer_failure("signer_helper", signature.error());
        }
        return signature;
    }

  private:
    std::filesystem::path private_key_;
};

} // namespace

auto RootSeatObservationIssuer::create_root_owned(SeatObservationIssuerConfiguration configuration)
    -> Result<std::unique_ptr<RootSeatObservationIssuer>> {
    if (!valid_broker_identity(configuration.issuer) || configuration.private_key.empty() ||
        !configuration.private_key.is_absolute() || ::geteuid() != 0 ||
        !secure_root_file(signer_path, false) ||
        !secure_root_file(configuration.private_key, true)) {
        return std::unexpected{Error::denied};
    }
    auto boot_source = std::make_unique<KernelSeatBootIdentitySource>();
    const auto boot = boot_source->current();
    if (!boot.has_value() || !valid_boot(*boot)) {
        return std::unexpected{boot.has_value() ? Error::denied : boot.error()};
    }
    return std::make_unique<RootSeatObservationIssuer>(
        std::move(configuration.issuer),
        std::make_unique<FixedSeatObservationRecordSigner>(std::move(configuration.private_key)),
        std::move(boot_source), *boot);
}

auto RootSeatObservationIssuer::create_for_testing(
    MachineIdentity issuer, std::unique_ptr<SeatObservationRecordSigner> signer,
    std::unique_ptr<SeatBootIdentitySource> boot_source)
    -> Result<std::unique_ptr<RootSeatObservationIssuer>> {
    if (!valid_broker_identity(issuer) || !signer || !boot_source) {
        return std::unexpected{Error::invalid_input};
    }
    const auto boot = boot_source->current();
    if (!boot.has_value() || !valid_boot(*boot)) {
        return std::unexpected{boot.has_value() ? Error::invalid_input : boot.error()};
    }
    return std::make_unique<RootSeatObservationIssuer>(std::move(issuer), std::move(signer),
                                                       std::move(boot_source), *boot);
}

auto RootSeatObservationIssuer::sign(const SeatObservationSignaturePurpose purpose,
                                     const MachineIdentity &issuer, const ByteView record)
    -> Result<Bytes> {
    if (purpose != SeatObservationSignaturePurpose::seat_observation_v1 || !signer_ ||
        !boot_source_ || issuer.pinned_key != issuer_.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto decoded = decode_seat_observation_record(record);
    if (!decoded.has_value()) {
        return std::unexpected{decoded.error()};
    }
    const auto current_boot = boot_source_->current();
    if (!current_boot.has_value() || current_boot->value != boot_at_start_.value ||
        decoded->context.seat_boot_identity.value != boot_at_start_.value) {
        return std::unexpected{Error::denied};
    }
    const auto canonical = encode_seat_observation_record(*decoded);
    if (!canonical.has_value() || !std::ranges::equal(*canonical, record)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto signature = signer_->sign_seat_observation_v1(*canonical);
    if (!signature.has_value() || signature->empty() ||
        signature->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    return signature;
}

auto RootSeatBootProofIssuer::create_root_owned(
    const SeatChallengeVerifierConfiguration &configuration, std::filesystem::path private_key)
    -> Result<std::unique_ptr<RootSeatBootProofIssuer>> {
    if (::geteuid() != 0 || private_key.empty() || !private_key.is_absolute() ||
        !secure_root_file(signer_path, false) || !secure_root_file(private_key, true)) {
        return std::unexpected{Error::denied};
    }
    auto verifier = RootSeatObservationChallengeVerifier::create_root_owned(configuration);
    if (!verifier.has_value()) {
        return std::unexpected{verifier.error()};
    }
    auto boot_source = std::make_unique<KernelSeatBootIdentitySource>();
    const auto boot = boot_source->current();
    if (!boot.has_value() || !valid_boot(*boot) ||
        boot->value != configuration.seat_boot_identity.value) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RootSeatBootProofIssuer>(
        std::move(*verifier),
        std::make_unique<FixedSeatBootProofRecordSigner>(std::move(private_key)),
        std::move(boot_source), *boot);
}

auto RootSeatBootProofIssuer::create_for_testing(
    const SeatChallengeVerifierConfiguration &configuration,
    std::unique_ptr<TargetChallengeRecordVerifier> challenge_verifier,
    std::unique_ptr<SeatBootProofRecordSigner> signer,
    std::unique_ptr<SeatBootIdentitySource> boot_source)
    -> Result<std::unique_ptr<RootSeatBootProofIssuer>> {
    if (!challenge_verifier || !signer || !boot_source) {
        return std::unexpected{Error::invalid_input};
    }
    auto verifier = RootSeatObservationChallengeVerifier::create_for_testing(
        configuration, std::move(challenge_verifier));
    if (!verifier.has_value()) {
        return std::unexpected{verifier.error()};
    }
    const auto boot = boot_source->current();
    if (!boot.has_value() || !valid_boot(*boot) ||
        boot->value != configuration.seat_boot_identity.value) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatBootProofIssuer>(std::move(*verifier), std::move(signer),
                                                     std::move(boot_source), *boot);
}

auto RootSeatBootProofIssuer::issue(const ByteView target_challenge_record,
                                    const ByteView target_challenge_signature)
    -> Result<SignedSeatBootProof> {
    if (!verifier_ || !signer_ || !boot_source_) {
        log_boot_issuer_failure("dependencies", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto expected =
        verifier_->verify_boot_proof_challenge(target_challenge_record, target_challenge_signature);
    if (!expected.has_value()) {
        log_boot_issuer_failure("challenge_verify", expected.error());
        return std::unexpected{expected.error()};
    }
    const auto current_boot = boot_source_->current();
    if (!current_boot.has_value() || current_boot->value != boot_at_start_.value) {
        const Error error = current_boot.has_value() ? Error::denied : current_boot.error();
        log_boot_issuer_failure("current_boot", error);
        return std::unexpected{Error::denied};
    }
    SeatBootProof proof{
        .request_id = expected->request_id,
        .route_id = expected->route_id,
        .target_preflight_nonce = expected->target_preflight_nonce,
        .target_broker = expected->target_broker,
        .target_route = expected->target_route,
        .seat_broker = expected->seat_broker,
        .seat_route = expected->seat_route,
        .target_boot_identity = expected->target_boot_identity,
        .seat_boot_identity = boot_at_start_,
    };
    const auto record = encode_seat_boot_proof_record(proof);
    if (!record.has_value()) {
        log_boot_issuer_failure("encode", record.error());
        return std::unexpected{record.error()};
    }
    const auto signature = signer_->sign_seat_boot_proof_v1(*record);
    if (!signature.has_value() || signature->empty() ||
        signature->size() > Limits::maximum_frame_bytes) {
        const Error error = signature.has_value() ? Error::denied : signature.error();
        log_boot_issuer_failure("sign", error);
        return std::unexpected{error};
    }
    return SignedSeatBootProof{.proof = std::move(proof), .signature = *signature};
}

} // namespace omarchy::privilege
