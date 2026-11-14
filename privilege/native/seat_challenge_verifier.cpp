#include "seat_challenge_verifier.hpp"

#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_signer.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <spawn.h>
#include <stop_token>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
#include <system_error>
#endif
#include <thread>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr char verifier_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_reaped_helpers = 8U;
constexpr std::size_t maximum_signature_bytes = Limits::maximum_frame_bytes;
constexpr std::size_t maximum_verifier_response_bytes = 2U * Limits::maximum_frame_bytes + 8'192U;

auto log_target_challenge_failure(const char *const stage, const Error error) -> void {
    std::cerr << "root-seat target-challenge stage=" << stage
              << " error=" << static_cast<int>(error) << '\n';
}

using MonotonicClock = std::chrono::steady_clock;
using ProcessId = decltype(::getpid());

// A killed helper can remain uninterruptible long enough that a request cannot synchronously
// reap it. Keep its eventual waitpid ownership in one bounded worker. Reservations count live
// helpers before handoff, so a stuck helper cannot cause unlimited processes or threads.
class HelperReaper final {
  public:
    class Reservation final {
      public:
        Reservation(const Reservation &) = delete;
        auto operator=(const Reservation &) -> Reservation & = delete;
        Reservation(Reservation &&) = delete;
        auto operator=(Reservation &&) -> Reservation & = delete;

        ~Reservation() {
            if (active_) {
                owner_.release_reservation();
            }
        }

        [[nodiscard]] auto hand_off(const ProcessId child) noexcept -> bool {
            const bool adopted = owner_.adopt_reserved(child);
            active_ = false;
            return adopted;
        }

        // std::optional performs in-place construction after HelperReaper has reserved capacity.
        explicit Reservation(HelperReaper &owner) noexcept : owner_{owner} {}

      private:
        HelperReaper &owner_;
        bool active_{true};
    };

    HelperReaper(const HelperReaper &) = delete;
    auto operator=(const HelperReaper &) -> HelperReaper & = delete;
    HelperReaper(HelperReaper &&) = delete;
    auto operator=(HelperReaper &&) -> HelperReaper & = delete;

    HelperReaper() = default;
    ~HelperReaper() {
        // The worker performs only WNOHANG waits. Waking it before jthread joins keeps static
        // destruction bounded even when a child remains uninterruptible until process exit.
        if (worker_.joinable()) {
            worker_.request_stop();
            wake_.notify_all();
        }
    }

    [[nodiscard]] auto reserve() -> std::optional<Reservation> {
        const std::scoped_lock lock{mutex_};
        if (reaper_start_unavailable_ || reservations_ + child_count_ >= maximum_reaped_helpers) {
            return std::nullopt;
        }
        ++reservations_;
        return std::optional<Reservation>{std::in_place, *this};
    }

#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
    [[nodiscard]] auto worker_running_for_test() const noexcept -> bool {
        return worker_.joinable();
    }

    auto fail_next_worker_start_for_test() noexcept -> void {
        const std::scoped_lock lock{mutex_};
        fail_next_worker_start_ = true;
    }

    [[nodiscard]] auto
    retains_child_and_blocks_reservations_for_test(const ProcessId child) const noexcept -> bool {
        return reaper_start_unavailable_ && child_count_ == 1U && children_.front() == child &&
               reservations_ == 0U;
    }
#endif

  private:
    auto release_reservation() noexcept -> void {
        const std::scoped_lock lock{mutex_};
        --reservations_;
    }

    [[nodiscard]] auto start_worker() -> std::jthread {
#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
        if (fail_next_worker_start_) {
            fail_next_worker_start_ = false;
            throw std::system_error{
                std::make_error_code(std::errc::resource_unavailable_try_again)};
        }
#endif
        return std::jthread{[this](const std::stop_token &stop) { reap(stop); }};
    }

    [[nodiscard]] auto adopt_reserved(const ProcessId child) noexcept -> bool {
        const std::unique_lock lock{mutex_};
        --reservations_;
        children_[child_count_] = child;
        ++child_count_;
        if (!worker_.joinable()) {
            try {
                worker_ = start_worker();
            } catch (const std::exception &) {
                // The caller killed this helper before handoff. Retain ownership and refuse
                // every later helper reservation rather than leaving an unreaped child behind.
                reaper_start_unavailable_ = true;
                return false;
            }
        }
        wake_.notify_one();
        return true;
    }

    auto reap(const std::stop_token &stop) -> void {
        std::unique_lock lock{mutex_};
        while (!stop.stop_requested()) {
            std::size_t index{};
            while (index < child_count_) {
                int status{};
                constexpr int wait_without_blocking = 1; // Linux WNOHANG ABI value.
                const ProcessId waited =
                    ::waitpid(children_[index], &status, wait_without_blocking);
                if (waited == children_[index] || (waited < 0 && errno == ECHILD)) {
                    --child_count_;
                    children_[index] = children_[child_count_];
                    continue;
                }
                ++index;
            }
            if (child_count_ == 0U) {
                wake_.wait(lock, stop, [this] { return child_count_ != 0U; });
            } else {
                (void)wake_.wait_for(lock, stop, std::chrono::milliseconds{10},
                                     [] { return false; });
            }
        }
    }

    std::mutex mutex_;
    std::condition_variable_any wake_;
    std::array<ProcessId, maximum_reaped_helpers> children_{};
    std::size_t child_count_{};
    std::size_t reservations_{};
    std::jthread worker_;
    bool reaper_start_unavailable_{};
#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
    bool fail_next_worker_start_{};
#endif
};

[[nodiscard]] auto helper_reaper() -> HelperReaper & {
    static HelperReaper instance;
    return instance;
}

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(
        value, [](const std::byte value_byte) { return value_byte != std::byte{}; });
}

[[nodiscard]] auto valid_broker_identity(const MachineIdentity &identity) noexcept -> bool {
    constexpr std::array<unsigned char, 11U> ed25519_name{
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

[[nodiscard]] auto valid_boot_identity(const BootIdentity &identity) noexcept -> bool {
    return identity.value.size() == 32U &&
           std::ranges::any_of(identity.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_route_label(const MachineIdentity &identity) noexcept -> bool {
    return !identity.pinned_key.empty() &&
           identity.pinned_key.size() <= Limits::maximum_frame_bytes &&
           std::ranges::find(identity.pinned_key, std::byte{}) == identity.pinned_key.end();
}

[[nodiscard]] auto valid_configuration(const SeatChallengeVerifierConfiguration &configuration)
    -> bool {
    return valid_broker_identity(configuration.target_broker) &&
           valid_boot_identity(configuration.target_boot_identity) &&
           valid_broker_identity(configuration.seat_broker) &&
           valid_route_label(configuration.route_target) &&
           valid_route_label(configuration.route_seat) && nonzero(configuration.route_id.value) &&
           valid_boot_identity(configuration.seat_boot_identity);
}

[[nodiscard]] auto valid_unsigned_freshness(const SeatFreshnessChallenge &challenge) -> bool {
    return nonzero(challenge.freshness_nonce.value) && challenge.sequence != 0U;
}

[[nodiscard]] auto secure_root_verifier() -> bool {
    const std::filesystem::path path{verifier_path};
    if (!path.is_absolute()) {
        return false;
    }
    int descriptor = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    const auto secure_directory = [](const int candidate) -> bool {
        struct stat metadata{};
        return ::fstat(candidate, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
               metadata.st_uid == 0 &&
               (static_cast<unsigned int>(metadata.st_mode) &
                (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
    };
    if (!secure_directory(descriptor)) {
        (void)::close(descriptor);
        return false;
    }
    for (const std::filesystem::path &component : path.parent_path().relative_path()) {
        const std::string name = component.string();
        const int child =
            ::openat(descriptor, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(descriptor);
        if (child < 0 || !secure_directory(child)) {
            if (child >= 0) {
                (void)::close(child);
            }
            return false;
        }
        descriptor = child;
    }
    const std::string filename = path.filename().string();
    const int executable =
        ::openat(descriptor, filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    (void)::close(descriptor);
    if (executable < 0) {
        return false;
    }
    struct stat metadata{};
    const bool secure =
        ::fstat(executable, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
        (static_cast<unsigned int>(metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
        (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
    (void)::close(executable);
    return secure;
}

[[nodiscard]] auto milliseconds_until(const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    const auto remaining = deadline - MonotonicClock::now();
    if (remaining <= MonotonicClock::duration::zero()) {
        return std::nullopt;
    }
    const auto rounded = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    return rounded.count() > std::numeric_limits<int>::max()
               ? std::optional<int>{std::numeric_limits<int>::max()}
               : std::optional<int>{static_cast<int>(rounded.count())};
}

[[nodiscard]] auto wait_for_descriptor(const int descriptor, const short events,
                                       const MonotonicClock::time_point deadline) -> bool {
    for (;;) {
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return false;
        }
        pollfd ready{.fd = descriptor, .events = events, .revents = 0};
        const int result = ::poll(&ready, 1U, *timeout);
        if (result < 0 && errno == EINTR) {
            continue;
        }
        return result > 0;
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
    Bytes result;
    std::array<std::byte, 4096U> buffer{};
    for (;;) {
        if (!wait_for_descriptor(descriptor, POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
        const ssize_t count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            return result;
        }
        const auto size = static_cast<std::size_t>(count);
        if (size > maximum_verifier_response_bytes - result.size()) {
            return std::unexpected{Error::unavailable};
        }
        result.insert(result.end(), buffer.begin(), buffer.begin() + count);
    }
}

[[nodiscard]] auto wait_for_child(const ProcessId child, const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    constexpr int wait_without_blocking = 1; // Linux WNOHANG ABI value.
    for (;;) {
        int status{};
        const ProcessId waited = ::waitpid(child, &status, wait_without_blocking);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return std::nullopt;
        }
        constexpr int sleep_maximum_milliseconds = 10;
        const int sleep = std::min(*timeout, sleep_maximum_milliseconds);
        if (::poll(nullptr, 0U, sleep) < 0 && errno != EINTR) {
            return std::nullopt;
        }
    }
}

auto terminate_and_reap(const ProcessId child, HelperReaper::Reservation &reservation) -> void {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    (void)::syscall(SYS_kill, child, kill_signal);
    if (!wait_for_child(child, MonotonicClock::now() + cleanup_timeout).has_value()) {
        // A failed kill can leave an uninterruptible child alive. The single bounded reaper keeps
        // ownership for an eventual waitpid without making this privileged request block.
        (void)reservation.hand_off(child);
    }
}

[[nodiscard]] auto append_field(Bytes &target, const ByteView field) -> bool {
    if (field.size() > std::numeric_limits<std::uint32_t>::max() ||
        target.size() > Limits::maximum_frame_bytes - sizeof(std::uint32_t) ||
        field.size() > Limits::maximum_frame_bytes - target.size() - sizeof(std::uint32_t)) {
        return false;
    }
    const auto size = static_cast<std::uint32_t>(field.size());
    for (int shift = 24; shift >= 0; shift -= 8) {
        target.push_back(static_cast<std::byte>(size >> static_cast<unsigned int>(shift)));
    }
    target.insert(target.end(), field.begin(), field.end());
    return true;
}

[[nodiscard]] constexpr auto wire_purpose(const SignedPurpose purpose) noexcept -> std::byte {
    return static_cast<std::byte>(static_cast<std::uint8_t>(purpose) + 1U);
}

static_assert(wire_purpose(SignedPurpose::challenge_v2) == std::byte{6});
static_assert(wire_purpose(SignedPurpose::challenge_v4) == std::byte{8});

[[nodiscard]] auto response_matches(const ByteView response, const ByteView key,
                                    const ByteView record, const std::byte purpose) -> bool {
    const std::array<std::byte, 6U> prefix{
        std::byte{'P'}, std::byte{'V'}, std::byte{'F'}, std::byte{'Y'}, std::byte{1}, purpose,
    };
    if (response.size() < prefix.size() ||
        !std::ranges::equal(response.first(prefix.size()), prefix)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    const auto parse_field = [&response, &cursor](const ByteView expected) -> bool {
        if (response.size() - cursor < sizeof(std::uint32_t)) {
            return false;
        }
        std::uint32_t size{};
        for (unsigned int index{}; index < sizeof(std::uint32_t); ++index) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (size != expected.size() || response.size() - cursor < size) {
            return false;
        }
        const bool equal = std::ranges::equal(response.subspan(cursor, size), expected);
        cursor += size;
        return equal;
    };
    return parse_field(key) && parse_field(record) && cursor == response.size();
}

class FixedTargetChallengeRecordVerifier final : public TargetChallengeRecordVerifier {
  public:
    [[nodiscard]] auto verify(const MachineIdentity &target_broker, const ByteView record,
                              const ByteView signature) const -> Result<void> override {
        if (::geteuid() != 0 || !secure_root_verifier() || !valid_broker_identity(target_broker) ||
            record.empty() || signature.empty() || signature.size() > maximum_signature_bytes) {
            log_target_challenge_failure("precondition", Error::denied);
            return std::unexpected{Error::denied};
        }
        auto reservation = helper_reaper().reserve();
        if (!reservation.has_value()) {
            log_target_challenge_failure("helper_reservation", Error::unavailable);
            return std::unexpected{Error::unavailable};
        }
        const auto challenge = decode_challenge_v2(record);
        if (!challenge.has_value()) {
            log_target_challenge_failure("record_decode", Error::denied);
            return std::unexpected{Error::denied};
        }
        const std::byte signed_purpose = wire_purpose(onward_challenge_signed_purpose(*challenge));
        Bytes request{
            std::byte{'P'}, std::byte{'V'}, std::byte{'R'},
            std::byte{'Q'}, std::byte{1},   signed_purpose,
        };
        if (!append_field(request, target_broker.pinned_key) || !append_field(request, record) ||
            !append_field(request, signature)) {
            log_target_challenge_failure("helper_request", Error::denied);
            return std::unexpected{Error::denied};
        }
        std::array<int, 2U> input{-1, -1};
        std::array<int, 2U> output{-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, input.data()) != 0) {
            log_target_challenge_failure("helper_socket", Error::unavailable);
            return std::unexpected{Error::unavailable};
        }
        if (::pipe2(output.data(), O_CLOEXEC) != 0) {
            (void)::close(input[0]);
            (void)::close(input[1]);
            log_target_challenge_failure("helper_pipe", Error::unavailable);
            return std::unexpected{Error::unavailable};
        }
        char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
        char role_option[] = "--role";
        char role[] = "broker";
        char purpose_option[] = "--purpose";
        std::string purpose{onward_challenge_helper_purpose(*challenge)};
        char *const arguments[]{
            executable, role_option, role, purpose_option, purpose.data(), nullptr,
        };
        char *const environment[]{nullptr};
        posix_spawn_file_actions_t actions{};
        const bool initialized = ::posix_spawn_file_actions_init(&actions) == 0;
        const bool ready =
            initialized &&
            ::posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO) == 0 &&
            ::posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO) == 0 &&
            ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ==
                0 &&
            ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
        ProcessId child{};
        const int spawned =
            ready ? ::posix_spawn(&child, verifier_path, &actions, nullptr, arguments, environment)
                  : -1;
        if (initialized) {
            (void)::posix_spawn_file_actions_destroy(&actions);
        }
        (void)::close(input[0]);
        (void)::close(output[1]);
        if (spawned != 0) {
            (void)::close(input[1]);
            (void)::close(output[0]);
            log_target_challenge_failure("helper_spawn", Error::unavailable);
            return std::unexpected{Error::unavailable};
        }
        const auto deadline = MonotonicClock::now() + helper_timeout;
        const bool sent = write_all_until(input[1], request, deadline);
        (void)::close(input[1]);
        const auto response = sent ? read_all_until(output[0], deadline)
                                   : Result<Bytes>{std::unexpected{Error::unavailable}};
        (void)::close(output[0]);
        const auto status = response.has_value() ? wait_for_child(child, deadline) : std::nullopt;
        if (!response.has_value()) {
            terminate_and_reap(child, *reservation);
            log_target_challenge_failure("helper_io", response.error());
            return std::unexpected{Error::unavailable};
        }
        if (!status.has_value()) {
            terminate_and_reap(child, *reservation);
            log_target_challenge_failure("helper_wait", Error::unavailable);
            return std::unexpected{Error::unavailable};
        }
        if (*status != 0) {
            log_target_challenge_failure("helper_status", Error::denied);
            return std::unexpected{Error::denied};
        }
        if (!response_matches(*response, target_broker.pinned_key, record, signed_purpose)) {
            log_target_challenge_failure("helper_response", Error::denied);
            return std::unexpected{Error::denied};
        }
        return {};
    }
};

} // namespace

#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
auto seat_challenge_reaper_reservation_is_threadless_for_test() -> bool {
    const auto reservation = helper_reaper().reserve();
    return reservation.has_value() && !helper_reaper().worker_running_for_test();
}

auto seat_challenge_reaper_adoption_starts_worker_for_test(const int child) -> bool {
    auto reservation = helper_reaper().reserve();
    if (!reservation.has_value()) {
        return false;
    }
    return reservation->hand_off(child) && helper_reaper().worker_running_for_test();
}

auto seat_challenge_reaper_worker_start_failure_retains_child_for_test(const int child) -> bool {
    auto reservation = helper_reaper().reserve();
    if (!reservation.has_value()) {
        return false;
    }
    helper_reaper().fail_next_worker_start_for_test();
    return !reservation->hand_off(child) && !helper_reaper().worker_running_for_test() &&
           helper_reaper().retains_child_and_blocks_reservations_for_test(child) &&
           !helper_reaper().reserve().has_value();
}
#endif

auto verify_target_challenge_record_root_owned(const MachineIdentity &target_broker,
                                               const ByteView record, const ByteView signature)
    -> Result<void> {
    const FixedTargetChallengeRecordVerifier verifier;
    return verifier.verify(target_broker, record, signature);
}

auto RootSeatObservationChallengeVerifier::create_root_owned(
    SeatChallengeVerifierConfiguration configuration)
    -> Result<std::unique_ptr<RootSeatObservationChallengeVerifier>> {
    if (::geteuid() != 0 || !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    return create_for_testing(std::move(configuration),
                              std::make_unique<FixedTargetChallengeRecordVerifier>());
}

auto RootSeatObservationChallengeVerifier::create_for_testing(
    SeatChallengeVerifierConfiguration configuration,
    std::unique_ptr<TargetChallengeRecordVerifier> record_verifier)
    -> Result<std::unique_ptr<RootSeatObservationChallengeVerifier>> {
    if (!valid_configuration(configuration) || !record_verifier) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatObservationChallengeVerifier>(std::move(configuration),
                                                                  std::move(record_verifier));
}

auto RootSeatObservationChallengeVerifier::verify(const SeatObservationSigningRequest &request)
    -> Result<VerifiedSeatObservationChallenge> {
    if (!valid_unsigned_freshness(request.challenge) ||
        request.target_broker.pinned_key != configuration_.target_broker.pinned_key ||
        request.target_challenge_record.empty() || request.target_challenge_signature.empty() ||
        request.target_challenge_signature.size() > maximum_signature_bytes) {
        return std::unexpected{Error::denied};
    }
    const auto signed_challenge = decode_challenge_v2(request.target_challenge_record);
    if (!signed_challenge.has_value() ||
        signed_challenge->broker_boot_identity.value != configuration_.target_boot_identity.value ||
        signed_challenge->target.pinned_key != configuration_.route_target.pinned_key ||
        signed_challenge->seat.pinned_key != configuration_.route_seat.pinned_key ||
        signed_challenge->route_id.value != configuration_.route_id.value ||
        signed_challenge->request_id.value != request.challenge.context.request_id.value ||
        signed_challenge->target_nonce.value !=
            request.challenge.context.target_preflight_nonce.value ||
        request.challenge.context.route_id.value != configuration_.route_id.value ||
        request.challenge.context.seat_broker.pinned_key != configuration_.seat_broker.pinned_key ||
        request.challenge.context.seat_boot_identity.value !=
            configuration_.seat_boot_identity.value) {
        return std::unexpected{Error::denied};
    }
    const auto valid_signature =
        record_verifier_->verify(configuration_.target_broker, request.target_challenge_record,
                                 request.target_challenge_signature);
    if (!valid_signature.has_value()) {
        return std::unexpected{valid_signature.error()};
    }
    return VerifiedSeatObservationChallenge{
        .challenge =
            {
                .context =
                    {
                        .request_id = signed_challenge->request_id,
                        .route_id = signed_challenge->route_id,
                        .target_preflight_nonce = signed_challenge->target_nonce,
                        .seat_broker = configuration_.seat_broker,
                        .seat_boot_identity = configuration_.seat_boot_identity,
                    },
                .freshness_nonce = request.challenge.freshness_nonce,
                .sequence = request.challenge.sequence,
            },
        .target_broker = configuration_.target_broker,
    };
}

auto RootSeatObservationChallengeVerifier::verify_boot_proof_challenge(
    const ByteView target_challenge_record, const ByteView target_challenge_signature) const
    -> Result<SeatBootProofExpected> {
    if (target_challenge_record.empty() || target_challenge_signature.empty() ||
        target_challenge_signature.size() > maximum_signature_bytes) {
        log_target_challenge_failure("boot_precondition", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto challenge = decode_challenge_v2(target_challenge_record);
    if (!challenge.has_value()) {
        log_target_challenge_failure("boot_decode", challenge.error());
        return std::unexpected{Error::denied};
    }
    if (challenge->broker_boot_identity.value != configuration_.target_boot_identity.value ||
        challenge->target.pinned_key != configuration_.route_target.pinned_key ||
        challenge->seat.pinned_key != configuration_.route_seat.pinned_key ||
        challenge->route_id.value != configuration_.route_id.value) {
        log_target_challenge_failure("boot_binding", Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto canonical = encode_challenge_v2(*challenge);
    if (!canonical.has_value() || !std::ranges::equal(*canonical, target_challenge_record)) {
        const Error error = canonical.has_value() ? Error::denied : canonical.error();
        log_target_challenge_failure("boot_canonical", error);
        return std::unexpected{Error::denied};
    }
    const auto verified = record_verifier_->verify(
        configuration_.target_broker, target_challenge_record, target_challenge_signature);
    if (!verified.has_value()) {
        log_target_challenge_failure("boot_helper_verify", verified.error());
        return std::unexpected{verified.error()};
    }
    return SeatBootProofExpected{
        .request_id = challenge->request_id,
        .route_id = challenge->route_id,
        .target_preflight_nonce = challenge->target_nonce,
        .target_broker = configuration_.target_broker,
        .target_route = configuration_.route_target,
        .seat_broker = configuration_.seat_broker,
        .seat_route = configuration_.route_seat,
        .target_boot_identity = configuration_.target_boot_identity,
    };
}

} // namespace omarchy::privilege
