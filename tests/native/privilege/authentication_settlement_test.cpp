#include <sys/wait.h>

#include "authentication_settlement.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

constexpr int linux_sigkill{9};
constexpr auto child_timeout{std::chrono::seconds{1}};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{other.release()} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    auto release() noexcept -> int {
        const int result = descriptor_;
        descriptor_ = -1;
        return result;
    }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto evidence() -> privilege::AuthenticationSettlementEvidence {
    privilege::AuthenticationSettlementEvidence result{};
    result.request_id.value.fill(std::byte{1});
    result.route_id.value.fill(std::byte{2});
    result.scope_id.value.fill(std::byte{3});
    result.caller_uid = 1000U;
    result.caller_pid = 41;
    result.caller_start_identity = 42U;
    result.caller_cgroup = 43U;
    result.broker_pid = 44;
    result.broker_start_identity = 45U;
    result.boot.value = privilege::Bytes(32U, std::byte{4});
    result.profile_epoch = 46U;
    result.policy_generation = 47U;
    return result;
}

[[nodiscard]] auto unique_directory() -> std::filesystem::path {
    return std::filesystem::temp_directory_path() /
           ("omarchy-authentication-settlement-" + std::to_string(::getpid()));
}

[[nodiscard]] auto wait_for_owned_child(const pid_t child) -> bool {
    const Descriptor pidfd{static_cast<int>(::syscall(SYS_pidfd_open, child, 0U))};
    if (pidfd.get() < 0) {
        return false;
    }
    pollfd pending{.fd = pidfd.get(), .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(child_timeout.count() * 1'000));
    if (ready != 1 ||
        (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) == 0U) {
        static_cast<void>(
            ::syscall(SYS_pidfd_send_signal, pidfd.get(), linux_sigkill, nullptr, 0U));
    }
    int status{};
    int waited{};
    do {
        waited = static_cast<int>(::waitpid(child, &status, 0));
    } while (waited < 0 && errno == EINTR);
    return ready == 1 && waited == child && WIFEXITED(status);
}

[[nodiscard]] auto read_child_result(const int descriptor, char &result) -> bool {
    pollfd pending{.fd = descriptor, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, static_cast<int>(child_timeout.count() * 1'000));
    return ready == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U &&
           ::read(descriptor, &result, 1U) == 1;
}

[[nodiscard]] auto spawn_prepared_writer(const std::array<int, 8U> &descriptors,
                                         const int start_descriptor, const int result_descriptor,
                                         const privilege::AuthenticationSettlementTestPaths &paths,
                                         const privilege::AuthenticationSettlementEvidence &record)
    -> pid_t {
    const pid_t child = ::fork();
    if (child != 0) {
        return child;
    }
    for (const int descriptor : descriptors) {
        if (descriptor != start_descriptor && descriptor != result_descriptor) {
            static_cast<void>(::close(descriptor));
        }
    }
    char start{};
    const bool started = ::read(start_descriptor, &start, 1U) == 1 && start == 'S';
    const auto written =
        started ? privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record)
                : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    const char result = written.has_value() ? 'S' : 'F';
    static_cast<void>(::write(result_descriptor, &result, 1U));
    static_cast<void>(::close(start_descriptor));
    static_cast<void>(::close(result_descriptor));
    _exit(written.has_value() ? 0 : 1);
}

[[nodiscard]] auto same_evidence(const privilege::AuthenticationSettlementEvidence &left,
                                 const privilege::AuthenticationSettlementEvidence &right) -> bool {
    return left.request_id.value == right.request_id.value &&
           left.route_id.value == right.route_id.value &&
           left.scope_id.value == right.scope_id.value && left.caller_uid == right.caller_uid &&
           left.caller_pid == right.caller_pid &&
           left.caller_start_identity == right.caller_start_identity &&
           left.caller_cgroup == right.caller_cgroup && left.broker_pid == right.broker_pid &&
           left.broker_start_identity == right.broker_start_identity &&
           left.boot.value == right.boot.value && left.profile_epoch == right.profile_epoch &&
           left.policy_generation == right.policy_generation;
}

[[nodiscard]] auto racing_initial_writers_preserve_one_immutable_record() -> bool {
    const auto directory = unique_directory();
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directory(directory, error);
    if (error || ::chmod(directory.c_str(), 0700U) != 0) {
        return check(false, "create racing fixture directory");
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto first = evidence();
    auto second = first;
    second.route_id.value.fill(std::byte{8});
    int first_start[2]{-1, -1};
    int second_start[2]{-1, -1};
    int first_result[2]{-1, -1};
    int second_result[2]{-1, -1};
    const bool piped =
        ::pipe2(first_start, O_CLOEXEC) == 0 && ::pipe2(second_start, O_CLOEXEC) == 0 &&
        ::pipe2(first_result, O_CLOEXEC) == 0 && ::pipe2(second_result, O_CLOEXEC) == 0;
    if (!piped) {
        for (const int descriptor : {
                 first_start[0],
                 first_start[1],
                 second_start[0],
                 second_start[1],
                 first_result[0],
                 first_result[1],
                 second_result[0],
                 second_result[1],
             }) {
            if (descriptor >= 0) {
                static_cast<void>(::close(descriptor));
            }
        }
        std::filesystem::remove_all(directory, error);
        return check(false, "create racing fixture pipes");
    }
    Descriptor first_start_reader{first_start[0]};
    Descriptor first_start_writer{first_start[1]};
    Descriptor second_start_reader{second_start[0]};
    Descriptor second_start_writer{second_start[1]};
    const Descriptor first_result_reader{first_result[0]};
    Descriptor first_result_writer{first_result[1]};
    const Descriptor second_result_reader{second_result[0]};
    Descriptor second_result_writer{second_result[1]};
    const std::array descriptors{
        first_start_reader.get(),   first_start_writer.get(),   second_start_reader.get(),
        second_start_writer.get(),  first_result_reader.get(),  first_result_writer.get(),
        second_result_reader.get(), second_result_writer.get(),
    };
    const pid_t first_child = spawn_prepared_writer(descriptors, first_start_reader.get(),
                                                    first_result_writer.get(), paths, first);
    const pid_t second_child = spawn_prepared_writer(descriptors, second_start_reader.get(),
                                                     second_result_writer.get(), paths, second);
    first_start_reader.reset();
    second_start_reader.reset();
    first_result_writer.reset();
    second_result_writer.reset();
    const char start{'S'};
    const bool started = first_child > 0 && second_child > 0 &&
                         ::write(first_start_writer.get(), &start, 1U) == 1 &&
                         ::write(second_start_writer.get(), &start, 1U) == 1;
    first_start_writer.reset();
    second_start_writer.reset();
    char first_outcome{};
    char second_outcome{};
    const bool first_reported = read_child_result(first_result_reader.get(), first_outcome);
    const bool second_reported = read_child_result(second_result_reader.get(), second_outcome);
    const bool first_reaped = first_child > 0 && wait_for_owned_child(first_child);
    const bool second_reaped = second_child > 0 && wait_for_owned_child(second_child);
    const auto retained =
        privilege::AuthenticationSettlementTestAccess::read_evidence(paths, first.request_id);
    const auto duplicate =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, first);
    const auto reread =
        privilege::AuthenticationSettlementTestAccess::read_evidence(paths, first.request_id);
    std::filesystem::remove_all(directory, error);
    const bool exactly_one = (first_outcome == 'S') != (second_outcome == 'S');
    const bool winner_retained = retained.has_value() && (same_evidence(*retained, first) ||
                                                          same_evidence(*retained, second));
    return check(started, "racing writers receive start signal") &&
           check(first_reported && second_reported, "racing writers report bounded outcomes") &&
           check(first_reaped && second_reaped, "racing writers are reaped") &&
           check(exactly_one, "exactly one initial writer publishes") &&
           check(winner_retained, "one writer's immutable evidence is retained") &&
           check(!duplicate.has_value(), "occupied request identifier refuses replacement") &&
           check(reread.has_value() && retained.has_value() && same_evidence(*reread, *retained),
                 "occupied write cannot replace retained evidence");
}

[[nodiscard]] auto cancellation_before_authentication_can_settle() -> bool {
    const auto directory = unique_directory();
    std::error_code error;
    std::filesystem::create_directory(directory, error);
    if (error || ::chmod(directory.c_str(), 0700U) != 0) {
        return false;
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto record = evidence();
    const auto prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record);
    const auto committed_refused =
        privilege::AuthenticationSettlementTestAccess::settle_cancelled_before_start(
            paths, {.request_id = record.request_id, .outcome = privilege::Committed{}});
    const auto unknown_refused =
        privilege::AuthenticationSettlementTestAccess::settle_cancelled_before_start(
            paths, {.request_id = record.request_id, .outcome = privilege::Unknown{}});
    const auto cancelled =
        privilege::AuthenticationSettlementTestAccess::settle_cancelled_before_start(
            paths, {.request_id = record.request_id, .outcome = privilege::NotStarted{}});
    const auto scanned = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    std::filesystem::remove_all(directory, error);
    return check(prepared.has_value() && !committed_refused.has_value() &&
                     !unknown_refused.has_value() && cancelled.has_value() && scanned.has_value() &&
                     *scanned == 1U,
                 "pre-authentication cancellation settles without starting "
                 "authentication");
}

[[nodiscard]] auto transitions_are_durable_and_generation_fenced() -> bool {
    const auto directory = unique_directory();
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directory(directory, error);
    if (error || ::chmod(directory.c_str(), 0700U) != 0) {
        return check(false, "create fixture directory");
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto record = evidence();
    const auto prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record);
    const auto authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::authenticating);
    const auto settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::settled);
    const auto scanned = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto pending = privilege::AuthenticationSettlementTestAccess::write_prepared(
        paths, {
                   .request_id = {.value = {std::byte{5}}},
                   .route_id = record.route_id,
                   .scope_id = record.scope_id,
                   .caller_uid = record.caller_uid,
                   .caller_pid = record.caller_pid,
                   .caller_start_identity = record.caller_start_identity,
                   .caller_cgroup = record.caller_cgroup,
                   .broker_pid = record.broker_pid,
                   .broker_start_identity = record.broker_start_identity,
                   .boot = record.boot,
                   .profile_epoch = record.profile_epoch,
                   .policy_generation = record.policy_generation,
               });
    const auto unresolved = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto second_settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, privilege::RequestId{.value = {std::byte{5}}},
        privilege::AuthenticationSettlementState::authenticating);
    const auto final_settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, privilege::RequestId{.value = {std::byte{5}}},
        privilege::AuthenticationSettlementState::settled);
    auto historical = record;
    historical.request_id.value.fill(std::byte{6});
    historical.boot.value.assign(32U, std::byte{9});
    const auto historical_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, historical);
    const auto historical_authenticating =
        privilege::AuthenticationSettlementTestAccess::transition(
            paths, historical.request_id, privilege::AuthenticationSettlementState::authenticating);
    const auto historical_settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, historical.request_id, privilege::AuthenticationSettlementState::settled);
    auto unresolved_historical = historical;
    unresolved_historical.request_id.value.fill(std::byte{7});
    const auto unresolved_historical_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, unresolved_historical);
    const auto blocked_retirement =
        privilege::AuthenticationSettlementTestAccess::retire_historical_settled(
            paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto preserved_historical =
        privilege::AuthenticationSettlementTestAccess::read_evidence(paths, historical.request_id);
    const auto unresolved_historical_authenticating =
        privilege::AuthenticationSettlementTestAccess::transition(
            paths, unresolved_historical.request_id,
            privilege::AuthenticationSettlementState::authenticating);
    const auto unresolved_historical_settled =
        privilege::AuthenticationSettlementTestAccess::transition(
            paths, unresolved_historical.request_id,
            privilege::AuthenticationSettlementState::settled);
    const auto retired = privilege::AuthenticationSettlementTestAccess::retire_historical_settled(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto current_history = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto mismatched = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch + 1U, record.policy_generation);
    const bool made_unsafe = ::chmod(directory.c_str(), 0755U) == 0;
    const auto unsafe = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const bool restored_mode = ::chmod(directory.c_str(), 0700U) == 0;
    std::filesystem::remove_all(directory, error);
    const auto missing = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    return check(prepared.has_value(), "prepared record is durable") &&
           check(authenticating.has_value(), "authenticating record replaces prepared") &&
           check(settled.has_value(), "settled record replaces authenticating") &&
           check(scanned.has_value() && *scanned == 1U, "settled matching record scans") &&
           check(pending.has_value(), "second record writes") &&
           check(!unresolved.has_value(), "unsettled record refuses handoff") &&
           check(second_settled.has_value() && final_settled.has_value(),
                 "second record reaches terminal authentication state") &&
           check(historical_prepared.has_value() && historical_authenticating.has_value() &&
                     historical_settled.has_value() && unresolved_historical_prepared.has_value(),
                 "old-boot records are durable before retirement") &&
           check(!blocked_retirement.has_value() && preserved_historical.has_value() &&
                     same_evidence(*preserved_historical, historical),
                 "unresolved history blocks retirement without partial deletion") &&
           check(unresolved_historical_authenticating.has_value() &&
                     unresolved_historical_settled.has_value() && retired.has_value() &&
                     *retired == 2U && current_history.has_value() && *current_history == 2U,
                 "fully settled old boot retires after complete validation") &&
           check(!mismatched.has_value(), "generation drift refuses handoff") &&
           check(made_unsafe && !unsafe.has_value() && restored_mode,
                 "unsafe ledger directory refuses handoff") &&
           check(!missing.has_value(), "missing initialized ledger refuses handoff");
}

[[nodiscard]] auto make_fixture_directory(const std::string_view suffix)
    -> std::optional<std::filesystem::path> {
    auto directory = std::filesystem::path{unique_directory().string() + std::string{suffix}};
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directory(directory, error);
    if (error || ::chmod(directory.c_str(), 0700U) != 0) {
        return std::nullopt;
    }
    return directory;
}

[[nodiscard]] auto boot_evidence_distinguishes_current_boot_from_history() -> bool {
    using Access = privilege::AuthenticationSettlementTestAccess;
    const auto directory = make_fixture_directory("-boot");
    if (!directory.has_value()) {
        return check(false, "create boot fixture directory");
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = *directory};
    const auto current = evidence();
    auto old_boot = current;
    old_boot.request_id.value.fill(std::byte{6});
    old_boot.boot.value.assign(32U, std::byte{9});
    const auto initialized = Access::initialize(paths);
    const auto reinitialized = Access::initialize(paths);
    const auto empty = Access::has_records_for_boot(paths, current.boot);
    const auto empty_unsettled = Access::has_unsettled_records(paths);
    const bool old_written =
        Access::write_prepared(paths, old_boot).has_value() &&
        Access::transition(paths, old_boot.request_id,
                           privilege::AuthenticationSettlementState::authenticating)
            .has_value() &&
        Access::transition(paths, old_boot.request_id,
                           privilege::AuthenticationSettlementState::settled)
            .has_value();
    const auto old_only = Access::has_records_for_boot(paths, current.boot);
    const auto old_unsettled = Access::has_unsettled_records(paths);
    const auto old_seen = Access::has_records_for_boot(paths, old_boot.boot);
    const bool current_written = Access::write_prepared(paths, current).has_value();
    const auto unsettled_current = Access::has_records_for_boot(paths, current.boot);
    const auto pending_unsettled = Access::has_unsettled_records(paths);
    const auto blocked = Access::retire_historical_settled(
        paths, current.boot, current.profile_epoch, current.policy_generation);
    const auto preserved = Access::read_evidence(paths, old_boot.request_id);
    const bool current_settled =
        Access::transition(paths, current.request_id,
                           privilege::AuthenticationSettlementState::authenticating)
            .has_value() &&
        Access::transition(paths, current.request_id,
                           privilege::AuthenticationSettlementState::settled)
            .has_value();
    const auto retired = Access::retire_historical_settled(
        paths, current.boot, current.profile_epoch, current.policy_generation);
    const auto settled_current = Access::has_records_for_boot(paths, current.boot);
    const auto settled_unsettled = Access::has_unsettled_records(paths);
    const auto kept =
        Access::scan(paths, current.boot, current.profile_epoch, current.policy_generation);
    std::error_code error;
    std::filesystem::remove_all(*directory, error);
    return check(initialized.has_value() && reinitialized.has_value(),
                 "an empty unmarked ledger directory is completed and then "
                 "idempotent") &&
           check(empty.has_value() && !*empty, "an empty ledger holds no current-boot record") &&
           check(old_written && old_only.has_value() && !*old_only && old_seen.has_value() &&
                     *old_seen,
                 "a settled old-boot record is history, not current-boot "
                 "evidence") &&
           check(current_written && unsettled_current.has_value() && *unsettled_current,
                 "an unsettled current-boot record is current-boot evidence") &&
           check(!blocked.has_value() && preserved.has_value() &&
                     same_evidence(*preserved, old_boot),
                 "an unsettled current-boot record blocks retirement without "
                 "deletion") &&
           check(empty_unsettled.has_value() && !*empty_unsettled && old_unsettled.has_value() &&
                     !*old_unsettled && pending_unsettled.has_value() && *pending_unsettled &&
                     settled_unsettled.has_value() && !*settled_unsettled,
                 "only prepared or authenticating records count as unsettled") &&
           check(current_settled && retired.has_value() && *retired == 1U &&
                     settled_current.has_value() && *settled_current && kept.has_value() &&
                     *kept == 1U,
                 "retirement removes old-boot history and keeps the settled "
                 "current-boot record");
}

[[nodiscard]] auto crashed_or_ambiguous_ledgers_never_initialize_silently() -> bool {
    using Access = privilege::AuthenticationSettlementTestAccess;
    const auto with_record = make_fixture_directory("-unmarked-record");
    const auto malformed = make_fixture_directory("-malformed");
    if (!with_record.has_value() || !malformed.has_value()) {
        return check(false, "create ambiguous fixture directories");
    }
    const privilege::AuthenticationSettlementTestPaths record_paths{.directory = *with_record};
    const privilege::AuthenticationSettlementTestPaths malformed_paths{.directory = *malformed};
    const bool record_written = Access::write_prepared(record_paths, evidence()).has_value();
    const auto refused = Access::initialize(record_paths);
    const bool marker_absent = !std::filesystem::exists(*with_record / ".initialized-v1");
    {
        std::ofstream const garbage{*malformed / std::string(32U, 'a')};
    }
    const auto unreadable = Access::has_records_for_boot(malformed_paths, evidence().boot);
    std::error_code error;
    std::filesystem::remove_all(*with_record, error);
    std::filesystem::remove_all(*malformed, error);
    return check(record_written && !refused.has_value() && marker_absent,
                 "an unmarked directory holding a record is never adopted as a "
                 "ledger") &&
           check(!unreadable.has_value(), "a malformed record refuses instead of "
                                          "reading as no current-boot evidence");
}

[[nodiscard]] auto interrupted_audit_refuses_fifo_without_waiting(const bool replace_marker)
    -> bool {
    using Access = privilege::AuthenticationSettlementTestAccess;
    const auto directory = make_fixture_directory(replace_marker ? "-fifo-marker" : "-fifo-record");
    if (!directory.has_value()) {
        return false;
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = *directory};
    const auto request = evidence().request_id;
    const auto fifo =
        *directory / (replace_marker ? ".initialized-v1" : "01010101010101010101010101010101");
    if (!Access::initialize(paths).has_value() || (replace_marker && ::unlink(fifo.c_str()) != 0) ||
        ::mkfifo(fifo.c_str(), 0600U) != 0) {
        std::error_code cleanup;
        std::filesystem::remove_all(*directory, cleanup);
        return false;
    }
    std::array<int, 2> channel{};
    if (::pipe2(channel.data(), O_CLOEXEC) != 0) {
        std::error_code cleanup;
        std::filesystem::remove_all(*directory, cleanup);
        return false;
    }
    Descriptor reader{channel[0]};
    Descriptor writer{channel[1]};
    const pid_t child = ::fork();
    if (child == 0) {
        reader.reset();
        const auto result = Access::audit_interrupted(paths, request);
        const char verdict = result == std::unexpected{privilege::Error::denied} ? 'D' : 'X';
        static_cast<void>(::write(writer.get(), &verdict, sizeof(verdict)));
        ::_exit(0);
    }
    writer.reset();
    char verdict{};
    const bool reported = child > 0 && read_child_result(reader.get(), verdict);
    const bool reaped = child > 0 && wait_for_owned_child(child);
    std::error_code cleanup;
    std::filesystem::remove_all(*directory, cleanup);
    return check(reported && reaped && verdict == 'D' && !cleanup,
                 "a FIFO in the ledger refuses without blocking its audit");
}

[[nodiscard]] auto interrupted_audit_preserves_canonical_evidence() -> bool {
    using Access = privilege::AuthenticationSettlementTestAccess;
    const auto directory = make_fixture_directory("-interrupted-audit");
    if (!directory.has_value()) {
        return false;
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = *directory};
    const auto expected = evidence();
    const bool marked = Access::initialize(paths).has_value();
    const bool prepared = Access::write_prepared(paths, expected).has_value();
    const auto refused_prepared = Access::audit_interrupted(paths, expected.request_id);
    const bool started =
        Access::transition(paths, expected.request_id,
                           privilege::AuthenticationSettlementState::authenticating)
            .has_value();
    const auto audit = Access::audit_interrupted(paths, expected.request_id);
    std::ifstream file{*directory / "01010101010101010101010101010101", std::ios::binary};
    const std::string persisted{std::istreambuf_iterator<char>{file}, {}};
    const bool matches = audit.has_value() && !persisted.empty() && audit->bytes == persisted &&
                         audit->evidence.request_id.value == expected.request_id.value;
    const bool settled = Access::transition(paths, expected.request_id,
                                            privilege::AuthenticationSettlementState::settled)
                             .has_value();
    const auto refused_settled = Access::audit_interrupted(paths, expected.request_id);
    std::error_code error;
    std::filesystem::remove_all(*directory, error);
    return check(marked && prepared && started && settled && matches &&
                     !refused_prepared.has_value() && !refused_settled.has_value(),
                 "interrupted audit returns unchanged canonical bytes only for "
                 "authenticating");
}

} // namespace

auto main() -> int {
    return interrupted_audit_refuses_fifo_without_waiting(false) &&
                   interrupted_audit_refuses_fifo_without_waiting(true) &&
                   interrupted_audit_preserves_canonical_evidence() &&
                   cancellation_before_authentication_can_settle() &&
                   transitions_are_durable_and_generation_fenced() &&
                   boot_evidence_distinguishes_current_boot_from_history() &&
                   crashed_or_ambiguous_ledgers_never_initialize_silently() &&
                   racing_initial_writers_preserve_one_immutable_record()
               ? 0
               : 1;
}
