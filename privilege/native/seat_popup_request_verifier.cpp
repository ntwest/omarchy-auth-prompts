#include "seat_popup_request_verifier.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_popup_service.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <pwd.h>
#include <stop_token>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr char verifier_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr char policy_path[] = "/etc/omarchy-privilege/root-policy-v1.json";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto helper_cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_reaped_helpers = 8U;
constexpr std::size_t maximum_response_bytes = 2U * Limits::maximum_frame_bytes + 8'192U;

using Clock = std::chrono::steady_clock;
using ChildProcessId = decltype(::getpid());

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
        auto hand_off(const ChildProcessId child) noexcept -> void {
            owner_.adopt_reserved(child);
            active_ = false;
        }
        explicit Reservation(HelperReaper &owner) noexcept : owner_{owner} {}

      private:
        HelperReaper &owner_;
        bool active_{true};
    };

    HelperReaper() : worker_{[this](const std::stop_token &stop) { reap(stop); }} {}
    ~HelperReaper() {
        // The worker only uses WNOHANG, so this wake makes its jthread join bounded even if a
        // helper remains uninterruptible until process exit.
        worker_.request_stop();
        wake_.notify_all();
    }
    HelperReaper(const HelperReaper &) = delete;
    auto operator=(const HelperReaper &) -> HelperReaper & = delete;
    HelperReaper(HelperReaper &&) = delete;
    auto operator=(HelperReaper &&) -> HelperReaper & = delete;

    [[nodiscard]] auto reserve() -> std::optional<Reservation> {
        const std::scoped_lock lock{mutex_};
        if (reservations_ + child_count_ >= maximum_reaped_helpers) {
            return std::nullopt;
        }
        ++reservations_;
        return std::optional<Reservation>{std::in_place, *this};
    }

  private:
    auto release_reservation() noexcept -> void {
        const std::scoped_lock lock{mutex_};
        --reservations_;
    }
    auto adopt_reserved(const ChildProcessId child) noexcept -> void {
        const std::scoped_lock lock{mutex_};
        --reservations_;
        children_[child_count_] = child;
        ++child_count_;
        wake_.notify_one();
    }
    auto reap(const std::stop_token &stop) -> void {
        std::unique_lock lock{mutex_};
        while (!stop.stop_requested()) {
            std::size_t index{};
            while (index < child_count_) {
                int status{};
                constexpr int wait_without_blocking = 1;
                const ChildProcessId waited =
                    ::waitpid(children_[index], &status, wait_without_blocking);
                if (waited == children_[index] || (waited < 0 && errno == ECHILD)) {
                    --child_count_;
                    children_[index] = children_[child_count_];
                } else {
                    ++index;
                }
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
    std::array<ChildProcessId, maximum_reaped_helpers> children_{};
    std::size_t child_count_{};
    std::size_t reservations_{};
    std::jthread worker_;
};

[[nodiscard]] auto helper_reaper() -> HelperReaper & {
    static HelperReaper instance;
    return instance;
}

[[nodiscard]] auto nonzero(const auto &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto route_allows(const RouteEnrollment &route, const HardwareKeyFingerprint &key)
    -> bool {
    return std::ranges::any_of(route.allowed_keys, [&key](const HardwareKeyFingerprint &allowed) {
        return allowed.value == key.value;
    });
}

[[nodiscard]] auto administrators(const RouteEnrollment &route) -> Bytes {
    Bytes result;
    for (const UserId uid : route.administrator_uids) {
        if (!result.empty()) {
            result.push_back(std::byte{','});
        }
        const std::string text = std::to_string(uid);
        for (const char character : text) {
            result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
        }
    }
    return result;
}

[[nodiscard]] auto secure_root_verifier() -> bool {
    const std::filesystem::path path{verifier_path};
    int parent = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parent < 0) {
        return false;
    }
    const auto secure_directory = [](const int descriptor) -> bool {
        struct stat status{};
        return ::fstat(descriptor, &status) == 0 && S_ISDIR(status.st_mode) && status.st_uid == 0 &&
               (static_cast<unsigned int>(status.st_mode) &
                (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
    };
    if (!secure_directory(parent)) {
        (void)::close(parent);
        return false;
    }
    for (const std::filesystem::path &component : path.parent_path().relative_path()) {
        const std::string part = component.string();
        const int child =
            ::openat(parent, part.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(parent);
        if (child < 0 || !secure_directory(child)) {
            if (child >= 0) {
                (void)::close(child);
            }
            return false;
        }
        parent = child;
    }
    const std::string filename = path.filename().string();
    const int executable = ::openat(parent, filename.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    (void)::close(parent);
    if (executable < 0) {
        return false;
    }
    struct stat status{};
    const bool secure =
        ::fstat(executable, &status) == 0 && S_ISREG(status.st_mode) && status.st_uid == 0 &&
        (static_cast<unsigned int>(status.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
        (static_cast<unsigned int>(status.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
    (void)::close(executable);
    return secure;
}

[[nodiscard]] auto remaining_milliseconds(const Clock::time_point deadline) -> std::optional<int> {
    const auto remaining = deadline - Clock::now();
    if (remaining <= Clock::duration::zero()) {
        return std::nullopt;
    }
    const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
    if (milliseconds > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(milliseconds);
}

[[nodiscard]] auto wait_for(const int descriptor, const short events,
                            const Clock::time_point deadline) -> bool {
    for (;;) {
        const auto timeout = remaining_milliseconds(deadline);
        if (!timeout.has_value()) {
            return false;
        }
        pollfd descriptor_state{.fd = descriptor, .events = events, .revents = 0};
        const int polled = ::poll(&descriptor_state, 1U, *timeout);
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        return polled > 0;
    }
}

[[nodiscard]] auto write_all(const int descriptor, const ByteView input,
                             const Clock::time_point deadline) -> bool {
    std::size_t offset{};
    while (offset < input.size()) {
        if (!wait_for(descriptor, POLLOUT, deadline)) {
            return false;
        }
        const ssize_t written = ::send(descriptor, input.data() + offset, input.size() - offset,
                                       MSG_DONTWAIT | MSG_NOSIGNAL);
        if (written < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (written <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

[[nodiscard]] auto read_all(const int descriptor, const Clock::time_point deadline)
    -> Result<Bytes> {
    Bytes output;
    std::array<std::byte, 4096U> buffer{};
    for (;;) {
        if (!wait_for(descriptor, POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
        const ssize_t read = ::read(descriptor, buffer.data(), buffer.size());
        if (read < 0 && errno == EINTR) {
            continue;
        }
        if (read <= 0) {
            return read == 0 ? Result<Bytes>{std::move(output)}
                             : Result<Bytes>{std::unexpected{Error::unavailable}};
        }
        const auto count = static_cast<std::size_t>(read);
        if (count > maximum_response_bytes - output.size()) {
            return std::unexpected{Error::unavailable};
        }
        output.insert(output.end(), buffer.begin(), buffer.begin() + read);
    }
}

auto terminate_and_reap(const ChildProcessId child, HelperReaper::Reservation &reservation)
    -> void {
    constexpr int kill_signal = 9; // Linux SIGKILL ABI value.
    (void)::syscall(SYS_kill, child, kill_signal);
    const auto deadline = Clock::now() + helper_cleanup_timeout;
    while (remaining_milliseconds(deadline).has_value()) {
        int ignored{};
        constexpr int wait_without_blocking = 1;
        const ChildProcessId waited = ::waitpid(child, &ignored, wait_without_blocking);
        if (waited == child || (waited < 0 && errno != EINTR)) {
            return;
        }
        constexpr int maximum_sleep_milliseconds = 10;
        const auto remaining = remaining_milliseconds(deadline);
        if (!remaining.has_value()) {
            reservation.hand_off(child);
            return;
        }
        if (::poll(nullptr, 0U, std::min(*remaining, maximum_sleep_milliseconds)) < 0 &&
            errno != EINTR) {
            reservation.hand_off(child);
            return;
        }
    }
    reservation.hand_off(child);
}

[[nodiscard]] auto wait_for_exit(const ChildProcessId child, const Clock::time_point deadline)
    -> std::optional<int> {
    for (;;) {
        int status{};
        constexpr int wait_without_blocking = 1;
        const ChildProcessId waited = ::waitpid(child, &status, wait_without_blocking);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        const auto timeout = remaining_milliseconds(deadline);
        if (!timeout.has_value()) {
            return std::nullopt;
        }
        if (::poll(nullptr, 0U, std::min(*timeout, 10)) < 0 && errno != EINTR) {
            return std::nullopt;
        }
    }
}

[[nodiscard]] auto append_field(Bytes &output, const ByteView field) -> bool {
    if (field.size() > std::numeric_limits<std::uint32_t>::max() ||
        field.size() > Limits::maximum_frame_bytes - output.size() - sizeof(std::uint32_t)) {
        return false;
    }
    const auto size = static_cast<std::uint32_t>(field.size());
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::byte>(size >> static_cast<unsigned int>(shift)));
    }
    output.insert(output.end(), field.begin(), field.end());
    return true;
}

// The verify helper's origin purpose byte. Onward challenge bytes come from
// onward_challenge_wire_purpose, the one mapping every seat-side helper caller shares.
constexpr auto origin_signature_purpose = std::byte{2};
static_assert(std::to_underlying(SignedPurpose::origin) + 1 ==
              std::to_integer<int>(origin_signature_purpose));
constexpr auto target_admission_probe_signature_purpose = std::byte{
    std::to_underlying(TargetExchangeResultSignaturePurpose::target_admission_probe_v1),
};

[[nodiscard]] auto response_matches(const ByteView response, const ByteView key,
                                    const ByteView record, const std::byte purpose) -> bool {
    constexpr std::array<std::byte, 6U> prefix{
        std::byte{'P'}, std::byte{'V'}, std::byte{'F'}, std::byte{'Y'}, std::byte{1}, std::byte{},
    };
    const std::array<std::byte, 6U> expected{
        prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], purpose,
    };
    if (response.size() < prefix.size() ||
        !std::ranges::equal(response.first(prefix.size()), expected)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    const auto field_matches = [&response, &cursor](const ByteView field) -> bool {
        if (response.size() - cursor < sizeof(std::uint32_t)) {
            return false;
        }
        std::uint32_t length{};
        for (unsigned int index{}; index < sizeof(length); ++index) {
            length = (length << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (length != field.size() || response.size() - cursor < length) {
            return false;
        }
        const bool matches = std::ranges::equal(response.subspan(cursor, length), field);
        cursor += length;
        return matches;
    };
    return field_matches(key) && field_matches(record) && cursor == response.size();
}

[[nodiscard]] auto verify_with_helper(const MachineIdentity &identity, const ByteView record,
                                      const ByteView signature, const char *const purpose,
                                      const std::byte signed_purpose) -> Result<void> {
    if (::geteuid() != 0 || !secure_root_verifier() || identity.pinned_key.empty() ||
        record.empty() || signature.empty() || signature.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::denied};
    }
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'},
        std::byte{'Q'}, std::byte{1},   signed_purpose,
    };
    if (!append_field(request, identity.pinned_key) || !append_field(request, record) ||
        !append_field(request, signature)) {
        return std::unexpected{Error::denied};
    }
    auto reservation = helper_reaper().reserve();
    if (!reservation.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    std::array<int, 2U> input{-1, -1};
    std::array<int, 2U> output{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, input.data()) != 0 ||
        ::pipe2(output.data(), O_CLOEXEC) != 0) {
        if (input[0] >= 0) {
            (void)::close(input[0]);
        }
        if (input[1] >= 0) {
            (void)::close(input[1]);
        }
        return std::unexpected{Error::unavailable};
    }
    const ChildProcessId child = ::fork();
    if (child == 0) {
        (void)::dup2(input[0], STDIN_FILENO);
        (void)::dup2(output[1], STDOUT_FILENO);
        const int null = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (null >= 0) {
            (void)::dup2(null, STDERR_FILENO);
        }
        (void)::close(input[0]);
        (void)::close(input[1]);
        (void)::close(output[0]);
        (void)::close(output[1]);
        if (null >= 0) {
            (void)::close(null);
        }
        if (::close_range(3U, UINT_MAX, 0U) != 0) {
            _exit(127);
        }
        char *const environment[]{nullptr};
        ::execle(verifier_path, verifier_path, "--role", "broker", "--purpose", purpose,
                 static_cast<char *>(nullptr), environment);
        _exit(127);
    }
    (void)::close(input[0]);
    (void)::close(output[1]);
    if (child < 0) {
        (void)::close(input[1]);
        (void)::close(output[0]);
        return std::unexpected{Error::unavailable};
    }
    const auto deadline = Clock::now() + helper_timeout;
    const bool sent = write_all(input[1], request, deadline);
    (void)::close(input[1]);
    const auto response =
        sent ? read_all(output[0], deadline) : Result<Bytes>{std::unexpected{Error::unavailable}};
    (void)::close(output[0]);
    const auto status = response.has_value() ? wait_for_exit(child, deadline) : std::nullopt;
    if (!response.has_value() || !status.has_value()) {
        terminate_and_reap(child, *reservation);
        return std::unexpected{Error::unavailable};
    }
    return *status == 0 && response_matches(*response, identity.pinned_key, record, signed_purpose)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

class FixedPopupSignedRecordVerifier final : public PopupSignedRecordVerifier {
  public:
    [[nodiscard]] auto verify_target_challenge(const MachineIdentity &identity,
                                               const ByteView record,
                                               const ByteView signature) const
        -> Result<void> override {
        const auto challenge = decode_challenge_v2(record);
        if (!challenge.has_value()) {
            return std::unexpected{Error::denied};
        }
        return verify_with_helper(identity, record, signature,
                                  onward_challenge_helper_purpose(*challenge),
                                  onward_challenge_wire_purpose(*challenge));
    }
    [[nodiscard]] auto verify_origin_proof(const MachineIdentity &identity, const ByteView record,
                                           const ByteView signature) const
        -> Result<void> override {
        return verify_with_helper(identity, record, signature, "origin", origin_signature_purpose);
    }
    [[nodiscard]] auto verify_target_admission_probe(const MachineIdentity &identity,
                                                     const ByteView record,
                                                     const ByteView signature) const
        -> Result<void> override {
        return verify_with_helper(identity, record, signature, "target-admission-probe-v1",
                                  target_admission_probe_signature_purpose);
    }
};

class SystemPopupAccountResolver final : public PopupAccountResolver {
  public:
    [[nodiscard]] auto name_for(const UserId uid) const -> Result<Bytes> override {
        constexpr std::size_t maximum_buffer = 65'536U;
        const long suggested = ::sysconf(_SC_GETPW_R_SIZE_MAX);
        const std::size_t size = suggested > 0 && std::cmp_less_equal(suggested, maximum_buffer)
                                     ? static_cast<std::size_t>(suggested)
                                     : maximum_buffer;
        std::vector<char> buffer(size);
        passwd entry{};
        passwd *result{};
        if (::getpwuid_r(uid, &entry, buffer.data(), buffer.size(), &result) != 0 ||
            result == nullptr || result->pw_name == nullptr || result->pw_name[0] == '\0') {
            return std::unexpected{Error::denied};
        }
        Bytes name;
        // INVARIANT: getpwuid_r returns a NUL-terminated character name in the supplied buffer.
        for (const auto *cursor = reinterpret_cast<const unsigned char *>(result->pw_name);
             *cursor != '\0'; ++cursor) {
            if (*cursor < 0x21U || *cursor > 0x7eU) {
                return std::unexpected{Error::denied};
            }
            name.push_back(static_cast<std::byte>(*cursor));
        }
        return name;
    }
};

// A v2 challenge fixes one of the route's keys. A v4 challenge fixes none and must list this
// seat's own route set in sorted order, or one member of it, with a listed hint. The seat does not
// require the route's seat_key_choice flag: the owner raises that flag on the target only.
[[nodiscard]] auto challenge_keys_match(const RouteEnrollment &route, const ChallengeV2 &challenge)
    -> bool {
    if (is_challenge_v4(challenge)) {
        return challenge.purpose == SignedPurpose::challenge_v4 &&
               challenge.selected_key.value.empty() && onward_list_matches_route(route, challenge);
    }
    return challenge.protocol_version == 2U && challenge.purpose == SignedPurpose::challenge_v2 &&
           challenge.allowed_keys.empty() && route_allows(route, challenge.selected_key);
}

// The card's key fields for one verified challenge, each label taken from root enrollment.
struct CardKeys final {
    Bytes selected_key_label;
    std::vector<Bytes> allowed_key_labels;
    HardwareKeyFingerprint fingerprint;
};

// A v2 card names the selected key's label. A v4 card names no key and lists every listed key's
// label in list order, with key_set_fingerprint of the list as its key field. A label that is
// missing or fails valid_key_label refuses the admission rather than being shown.
[[nodiscard]] auto card_keys_for(const RootPolicy &policy, const ChallengeV2 &challenge)
    -> Result<CardKeys> {
    if (!is_challenge_v4(challenge)) {
        auto label = policy.label_for_displayed_key(challenge.selected_key);
        if (!label.has_value() || !valid_key_label(*label)) {
            return std::unexpected{Error::denied};
        }
        return CardKeys{
            .selected_key_label = std::move(*label),
            .allowed_key_labels = {},
            .fingerprint = challenge.selected_key,
        };
    }
    std::vector<Bytes> labels;
    labels.reserve(challenge.allowed_keys.size());
    for (const HardwareKeyFingerprint &key : challenge.allowed_keys) {
        auto label = policy.label_for_displayed_key(key);
        if (!label.has_value() || !valid_key_label(*label)) {
            return std::unexpected{Error::denied};
        }
        labels.push_back(std::move(*label));
    }
    auto fingerprint = key_set_fingerprint(challenge.allowed_keys);
    if (!fingerprint.has_value()) {
        return std::unexpected{Error::denied};
    }
    return CardKeys{
        .selected_key_label = {},
        .allowed_key_labels = std::move(labels),
        .fingerprint = std::move(*fingerprint),
    };
}

[[nodiscard]] auto challenge_matches(const RootPolicy &policy, const RouteEnrollment &route,
                                     const SeatPopupAdmissionRequest &request,
                                     const ChallengeV2 &challenge) -> bool {
    const Bytes administrator_policy = administrators(route);
    return challenge_keys_match(route, challenge) &&
           challenge.route_id.value == request.route_id.value &&
           nonzero(challenge.request_id.value) && nonzero(challenge.target_nonce.value) &&
           challenge.approval_deadline > std::chrono::nanoseconds{} &&
           challenge.approval_deadline <= policy.limits().maximum_approval_lifetime &&
           challenge.approval_deadline <= route.route.remaining_lifetime &&
           // The target signs its own nonzero generation. The seat's RootPolicy is local.
           challenge.policy_generation != 0U &&
           challenge.requester.pinned_key == route.route.requester.pinned_key &&
           challenge.target.pinned_key == route.route.target.pinned_key &&
           challenge.seat.pinned_key == route.route.seat.pinned_key &&
           challenge.execution_uid == 0U && challenge.attested_original_caller.uid != 0U &&
           challenge.attested_original_caller.pid > 0 &&
           challenge.attested_original_caller.start_identity != 0U &&
           std::ranges::find(route.caller_uids, challenge.attested_original_caller.uid) !=
               route.caller_uids.end() &&
           challenge.administrator_policy.digest == administrator_policy;
}

[[nodiscard]] auto retained_begin_is_valid(const RootPolicy &policy,
                                           const RootRetainedPopupBegin &begin,
                                           const PopupSignedRecordVerifier &signature_verifier)
    -> Result<ChallengeV2> {
    const RouteEnrollment *const route = policy.find_route(begin.route_id);
    const auto challenge = decode_challenge_v2(begin.target_challenge_record);
    const auto origin =
        decode_origin_attestation_record(begin.origin_proof_record, begin.origin_proof_signature);
    const SeatPopupAdmissionRequest request{
        .route_id = begin.route_id,
        .target_challenge_record = begin.target_challenge_record,
        .target_challenge_signature = begin.target_challenge_signature,
        .origin_proof_record = begin.origin_proof_record,
        .origin_proof_signature = begin.origin_proof_signature,
    };
    if (route == nullptr || !challenge.has_value() || !origin.has_value() ||
        !nonzero(begin.seat_nonce.value) || begin.receipt_at < std::chrono::nanoseconds{} ||
        begin.target_challenge_signature.empty() ||
        begin.target_challenge_signature.size() > Limits::maximum_frame_bytes ||
        !challenge_matches(policy, *route, request, *challenge)) {
        return std::unexpected{Error::denied};
    }
    const auto canonical_challenge = encode_challenge_v2(*challenge);
    const auto canonical_origin = encode_origin_attestation_record(*origin);
    const auto binding =
        origin_proof_binding_digest(begin.origin_proof_record, begin.origin_proof_signature);
    const auto invocation = invocation_digest(challenge->invocation);
    if (!canonical_challenge.has_value() || *canonical_challenge != begin.target_challenge_record ||
        !canonical_origin.has_value() || *canonical_origin != begin.origin_proof_record ||
        !binding.has_value() || !invocation.has_value() ||
        challenge->origin_proof_binding.value != binding->value ||
        origin->route_id.value != challenge->route_id.value ||
        origin->request_id.value != challenge->request_id.value ||
        origin->target_nonce.value != challenge->target_nonce.value ||
        origin->requester_caller.uid != challenge->attested_original_caller.uid ||
        origin->requester_caller.pid != challenge->attested_original_caller.pid ||
        origin->requester_caller.start_identity !=
            challenge->attested_original_caller.start_identity ||
        origin->requester_broker.pinned_key != route->requester_broker.pinned_key ||
        origin->invocation_digest.value != invocation->value) {
        return std::unexpected{Error::denied};
    }
    const auto target_verified = signature_verifier.verify_target_challenge(
        route->target_broker, begin.target_challenge_record, begin.target_challenge_signature);
    const auto origin_verified = signature_verifier.verify_origin_proof(
        route->requester_broker, begin.origin_proof_record, begin.origin_proof_signature);
    if (!target_verified.has_value() || !origin_verified.has_value()) {
        return std::unexpected{Error::denied};
    }
    return *challenge;
}

[[nodiscard]] auto deadline_after(const std::chrono::nanoseconds receipt,
                                  const std::chrono::nanoseconds lifetime)
    -> Result<std::chrono::nanoseconds> {
    if (receipt < std::chrono::nanoseconds{} || lifetime <= std::chrono::nanoseconds{} ||
        receipt > std::chrono::nanoseconds::max() - lifetime) {
        return std::unexpected{Error::expired};
    }
    return receipt + lifetime;
}

} // namespace

auto AuthenticatedTargetExchange::create_root_owned(RootRetainedPopupBegin begin,
                                                    SeatPopupClock &clock)
    -> Result<std::unique_ptr<AuthenticatedTargetExchange>> {
    if (::geteuid() != 0 || !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    auto policy = RootPolicy::load_root_owned(policy_path);
    if (!policy.has_value()) {
        return std::unexpected{policy.error()};
    }
    return create_for_testing(std::make_shared<const RootPolicy>(std::move(*policy)),
                              std::move(begin), clock,
                              std::make_unique<FixedPopupSignedRecordVerifier>());
}

auto AuthenticatedTargetExchange::create_for_testing(
    std::shared_ptr<const RootPolicy> policy, RootRetainedPopupBegin begin, SeatPopupClock &clock,
    std::unique_ptr<PopupSignedRecordVerifier> signature_verifier)
    -> Result<std::unique_ptr<AuthenticatedTargetExchange>> {
    if (!policy || !signature_verifier) {
        return std::unexpected{Error::invalid_input};
    }
    const auto verified = retained_begin_is_valid(*policy, begin, *signature_verifier);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    return std::make_unique<AuthenticatedTargetExchange>(ConstructionToken{}, std::move(policy),
                                                         std::move(begin), clock,
                                                         std::move(signature_verifier));
}

auto AuthenticatedTargetExchange::admit(const ByteView target_live_proof_record,
                                        const ByteView target_live_proof_signature)
    -> Result<SeatPopupTrustedTargetSession> {
    if (consumed_.exchange(true)) {
        return std::unexpected{Error::denied};
    }
    // The nonce is consumed before returning a session, including when a later caller repeats
    // the same signed TAP record after an unsuccessful handoff attempt.
    const auto challenge = retained_begin_is_valid(*policy_, begin_, *signature_verifier_);
    const auto probe = decode_target_admission_probe_record(target_live_proof_record);
    const RouteEnrollment *const route = policy_->find_route(begin_.route_id);
    const auto digest = challenge.has_value()
                            ? onward_challenge_digest(*challenge)
                            : Result<ChallengeDigest>{std::unexpected{challenge.error()}};
    if (!challenge.has_value() || !probe.has_value() || route == nullptr ||
        target_live_proof_signature.empty() ||
        target_live_proof_signature.size() > Limits::maximum_frame_bytes || !digest.has_value() ||
        probe->request_id.value != challenge->request_id.value ||
        probe->route_id.value != begin_.route_id.value ||
        probe->seat_nonce.value != begin_.seat_nonce.value ||
        probe->challenge_digest.value != digest->value ||
        probe->target_boot_identity.value != challenge->broker_boot_identity.value ||
        probe->remaining_lifetime <= std::chrono::nanoseconds{} ||
        probe->remaining_lifetime > challenge->approval_deadline ||
        probe->remaining_lifetime > policy_->limits().maximum_approval_lifetime) {
        return std::unexpected{Error::denied};
    }
    const auto canonical_probe = encode_target_admission_probe_record(*probe);
    const auto probe_verified = signature_verifier_->verify_target_admission_probe(
        route->target_broker, target_live_proof_record, target_live_proof_signature);
    if (!canonical_probe.has_value() ||
        !std::ranges::equal(*canonical_probe, target_live_proof_record) ||
        !probe_verified.has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto probe_receipt = clock_.now();
    const auto begin_deadline = deadline_after(begin_.receipt_at, challenge->approval_deadline);
    const auto probe_deadline = deadline_after(probe_receipt, probe->remaining_lifetime);
    if (!begin_deadline.has_value() || !probe_deadline.has_value() ||
        probe_receipt < begin_.receipt_at ||
        probe_receipt - begin_.receipt_at >= maximum_begin_to_probe_age) {
        return std::unexpected{Error::expired};
    }
    const auto deadline = std::min(*begin_deadline, *probe_deadline);
    if (deadline <= probe_receipt) {
        return std::unexpected{Error::expired};
    }
    return SeatPopupTrustedTargetSession{
        begin_.route_id,
        challenge->broker_boot_identity,
        deadline,
        probe_receipt,
        begin_.target_challenge_record,
        begin_.target_challenge_signature,
        begin_.origin_proof_record,
        begin_.origin_proof_signature,
    };
}

RootSeatPopupRequestVerifier::RootSeatPopupRequestVerifier(
    std::shared_ptr<const RootPolicy> policy, SeatPopupTrustedTargetSession target_session,
    SeatPopupClock &clock, std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
    std::unique_ptr<PopupAccountResolver> account_resolver, ConstructionToken) noexcept
    : policy_{std::move(policy)}, target_session_{std::move(target_session)}, clock_{clock},
      signature_verifier_{std::move(signature_verifier)},
      account_resolver_{std::move(account_resolver)} {}

auto RootSeatPopupRequestVerifier::offers_key_choice() const noexcept -> bool {
    const auto *const route = policy_->find_route(target_session_.route_id());
    return route != nullptr && route->seat_key_choice;
}

auto RootSeatPopupRequestVerifier::approval_factor(const HardwareKeyFingerprint &key) const noexcept
    -> ApprovalFactor {
    for (const DisplayedHardwareKeyEnrollment &displayed : policy_->displayed_keys()) {
        if (displayed.fingerprint.value == key.value) {
            return displayed.approval;
        }
    }
    return ApprovalFactor::pin;
}

auto RootSeatPopupRequestVerifier::create_root_owned(
    const SeatPopupTrustedTargetSession &target_session, SeatPopupClock &clock)
    -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>> {
    if (::geteuid() != 0 || !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    auto policy = RootPolicy::load_root_owned(policy_path);
    if (!policy.has_value()) {
        return std::unexpected{policy.error()};
    }
    if (!target_session.has_exact_begin_records()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RootSeatPopupRequestVerifier>(
        std::make_shared<const RootPolicy>(std::move(*policy)), target_session, clock,
        std::make_unique<FixedPopupSignedRecordVerifier>(),
        std::make_unique<SystemPopupAccountResolver>(), ConstructionToken{});
}

auto RootSeatPopupRequestVerifier::create_for_testing(
    std::shared_ptr<const RootPolicy> policy, RouteId target_route_id,
    BootIdentity target_boot_identity, SeatPopupClock &clock,
    std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
    std::unique_ptr<PopupAccountResolver> account_resolver)
    -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>> {
    if (!policy || !signature_verifier || !account_resolver ||
        target_boot_identity.value.size() != 32U || !nonzero(target_boot_identity.value)) {
        return std::unexpected{Error::invalid_input};
    }
    SeatPopupTrustedTargetSession target_session{
        target_route_id,
        std::move(target_boot_identity),
        std::chrono::nanoseconds{},
        std::chrono::nanoseconds{},
    };
    return std::make_unique<RootSeatPopupRequestVerifier>(
        std::move(policy), std::move(target_session), clock, std::move(signature_verifier),
        std::move(account_resolver), ConstructionToken{});
}

auto RootSeatPopupRequestVerifier::create_for_testing(
    std::shared_ptr<const RootPolicy> policy, SeatPopupTrustedTargetSession target_session,
    SeatPopupClock &clock, std::unique_ptr<PopupSignedRecordVerifier> signature_verifier,
    std::unique_ptr<PopupAccountResolver> account_resolver)
    -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>> {
    if (!policy || !signature_verifier || !account_resolver ||
        target_session.target_boot_identity().value.size() != 32U ||
        !nonzero(target_session.target_boot_identity().value) ||
        target_session.target_deadline() <= std::chrono::nanoseconds{}) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatPopupRequestVerifier>(
        std::move(policy), std::move(target_session), clock, std::move(signature_verifier),
        std::move(account_resolver), ConstructionToken{});
}

auto RootSeatPopupRequestVerifier::verify(const SeatPopupAdmissionRequest &request)
    -> Result<VerifiedSeatPopupAdmission> {
    const RouteEnrollment *const route = policy_->find_route(request.route_id);
    const auto challenge = decode_challenge_v2(request.target_challenge_record);
    const auto origin = decode_origin_attestation_record(request.origin_proof_record,
                                                         request.origin_proof_signature);
    if (route == nullptr || !challenge.has_value() || !origin.has_value() ||
        request.target_challenge_signature.empty() ||
        request.target_challenge_signature.size() > Limits::maximum_frame_bytes ||
        !challenge_matches(*policy_, *route, request, *challenge) ||
        target_session_.route_id().value != request.route_id.value ||
        challenge->broker_boot_identity.value != target_session_.target_boot_identity().value ||
        challenge->invocation.output_recipient.machine.pinned_key !=
            route->route.requester.pinned_key ||
        challenge->invocation.output_recipient.uid != challenge->attested_original_caller.uid) {
        return std::unexpected{Error::denied};
    }
    if (target_session_.has_exact_begin_records() &&
        (request.target_challenge_record != target_session_.target_challenge_record() ||
         request.target_challenge_signature != target_session_.target_challenge_signature() ||
         request.origin_proof_record != target_session_.origin_proof_record() ||
         request.origin_proof_signature != target_session_.origin_proof_signature())) {
        return std::unexpected{Error::denied};
    }
    const auto canonical_challenge = encode_challenge_v2(*challenge);
    const auto canonical_origin = encode_origin_attestation_record(*origin);
    const auto binding =
        origin_proof_binding_digest(request.origin_proof_record, request.origin_proof_signature);
    const auto invocation = invocation_digest(challenge->invocation);
    if (!canonical_challenge.has_value() ||
        *canonical_challenge != request.target_challenge_record || !canonical_origin.has_value() ||
        *canonical_origin != request.origin_proof_record || !binding.has_value() ||
        !invocation.has_value() || challenge->origin_proof_binding.value != binding->value ||
        origin->route_id.value != challenge->route_id.value ||
        origin->request_id.value != challenge->request_id.value ||
        origin->target_nonce.value != challenge->target_nonce.value ||
        origin->requester_caller.uid != challenge->attested_original_caller.uid ||
        origin->requester_caller.pid != challenge->attested_original_caller.pid ||
        origin->requester_caller.start_identity !=
            challenge->attested_original_caller.start_identity ||
        origin->requester_broker.pinned_key != route->requester_broker.pinned_key ||
        origin->invocation_digest.value != invocation->value) {
        return std::unexpected{Error::denied};
    }
    auto card_keys = card_keys_for(*policy_, *challenge);
    if (!card_keys.has_value()) {
        return std::unexpected{card_keys.error()};
    }
    const auto target_verified = signature_verifier_->verify_target_challenge(
        route->target_broker, request.target_challenge_record, request.target_challenge_signature);
    if (!target_verified.has_value()) {
        return std::unexpected{target_verified.error()};
    }
    const auto origin_verified = signature_verifier_->verify_origin_proof(
        route->requester_broker, request.origin_proof_record, request.origin_proof_signature);
    if (!origin_verified.has_value()) {
        return std::unexpected{origin_verified.error()};
    }
    const auto requester = account_resolver_->name_for(challenge->attested_original_caller.uid);
    const auto execution = account_resolver_->name_for(challenge->execution_uid);
    const auto digest = onward_challenge_digest(*challenge);
    if (!requester.has_value() || !execution.has_value() || !digest.has_value() ||
        *requester != Bytes{std::byte{'n'}, std::byte{'t'}, std::byte{'w'}} ||
        *execution != Bytes{std::byte{'r'}, std::byte{'o'}, std::byte{'o'}, std::byte{'t'}} ||
        challenge->broker_boot_identity.value.size() != 32U ||
        !nonzero(challenge->broker_boot_identity.value) ||
        policy_->boot_identity().value.size() != 32U || !nonzero(policy_->boot_identity().value)) {
        return std::unexpected{Error::denied};
    }
    auto remaining = challenge->approval_deadline;
    if (target_session_.has_exact_begin_records()) {
        const auto now = clock_.now();
        if (now < std::chrono::nanoseconds{} || now < target_session_.target_probe_receipt() ||
            now >= target_session_.target_deadline()) {
            return std::unexpected{Error::expired};
        }
        remaining = target_session_.target_deadline() - now;
        if (remaining <= std::chrono::nanoseconds{} || remaining > challenge->approval_deadline) {
            return std::unexpected{Error::expired};
        }
    }
    return VerifiedSeatPopupAdmission{
        .request_id = challenge->request_id,
        .route_id = challenge->route_id,
        .target_challenge_digest = *digest,
        .card =
            {
                .request_id = challenge->request_id,
                .target_boot_identity = challenge->broker_boot_identity,
                .target_remaining_lifetime = remaining,
                .requester_label = route->route.requester.pinned_key,
                .target_label = route->route.target.pinned_key,
                .seat_label = route->route.seat.pinned_key,
                .requesting_account = *requester,
                .execution_account = *execution,
                .selected_key_label = card_keys->selected_key_label,
                .allowed_key_labels = card_keys->allowed_key_labels,
                .key_fingerprint = card_keys->fingerprint,
                .argv = challenge->invocation.argv,
            },
        .issuer_broker = route->seat_broker,
        .issuer_boot_identity = policy_->boot_identity(),
        .approval_seat = route->seat_broker,
        .selected_key = card_keys->fingerprint,
        .allowed_keys = challenge->allowed_keys,
    };
}

} // namespace omarchy::privilege
