#include "broker_executor.hpp"
#include "outcomes.hpp"
#include "types.hpp"

#include <array>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <functional>
#include <limits>
#include <linux/sched.h>
#include <map>
#include <memory>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_supervised_workers{16U};
constexpr std::size_t maximum_retained_jobs{maximum_supervised_workers};
constexpr std::byte cancel_command{std::byte{1}};
constexpr std::byte ready_notice{std::byte{2}};
constexpr std::byte cancel_acknowledgement{std::byte{3}};
constexpr int forced_termination_signal = 9; // SIGKILL, checked by CMake for this target.
constexpr int child_exit_signal = 17;        // SIGCHLD, checked by CMake for this target.

class Descriptor final {
  public:
    Descriptor() noexcept = default;
    explicit Descriptor(const int value) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    auto reset(const int value = -1) noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = value;
    }

  private:
    int value_{-1};
};

enum class ChildExit : int { acknowledged_cancellation = 0, unavailable = 127 };

auto child_main(int control) noexcept -> void {
    constexpr int child_control_descriptor = 3;
    if (control != child_control_descriptor) {
        if (::dup3(control, child_control_descriptor, O_CLOEXEC) < 0) {
            _exit(static_cast<int>(ChildExit::unavailable));
        }
        (void)::close(control);
        control = child_control_descriptor;
    }
    if (::syscall(SYS_close_range, 0U, 2U, 0U) != 0 ||
        ::syscall(SYS_close_range, 4U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
        _exit(static_cast<int>(ChildExit::unavailable));
    }
    const std::array<std::byte, 1> ready{ready_notice};
    if (::send(control, ready.data(), ready.size(), MSG_NOSIGNAL) != 1) {
        _exit(static_cast<int>(ChildExit::unavailable));
    }
    std::array<std::byte, 1> command{};
    const auto received = ::recv(control, command.data(), command.size(), 0);
    if (received != 1 || command.front() != cancel_command) {
        _exit(static_cast<int>(ChildExit::unavailable));
    }
    const std::array<std::byte, 1> acknowledgement{cancel_acknowledgement};
    if (::send(control, acknowledgement.data(), acknowledgement.size(), MSG_NOSIGNAL) != 1) {
        _exit(static_cast<int>(ChildExit::unavailable));
    }
    _exit(static_cast<int>(ChildExit::acknowledged_cancellation));
}

[[nodiscard]] auto id_key(const RequestId &request_id) noexcept -> std::array<std::byte, 16> {
    return request_id.value;
}

[[nodiscard]] auto active_status(const ExecutorStatus status) noexcept -> bool {
    return status == ExecutorStatus::pending || status == ExecutorStatus::cancellation_pending;
}

[[nodiscard]] auto set_nonblocking(const int descriptor) noexcept -> bool {
    const int flags = ::fcntl(descriptor, F_GETFL);
    if (flags < 0) {
        return false;
    }
    const auto requested = std::bit_or<unsigned int>{}(static_cast<unsigned int>(flags),
                                                       static_cast<unsigned int>(O_NONBLOCK));
    return requested <= static_cast<unsigned int>(std::numeric_limits<int>::max()) &&
           ::fcntl(descriptor, F_SETFL, static_cast<int>(requested)) == 0;
}

} // namespace

struct BrokerExecutorSupervisor::Impl final {
    struct Job final {
        Descriptor control;
        Descriptor pidfd;
        ProcessId child{};
        ExecutorStatus status{ExecutorStatus::pending};
        bool cancellation_acknowledged{};
        bool force_unknown{};
    };

    explicit Impl(const std::size_t limit) : maximum_workers{limit} {}

    static auto terminate(Job &job) noexcept -> bool {
        if (!job.pidfd.valid() || ::syscall(SYS_pidfd_send_signal, job.pidfd.get(),
                                            forced_termination_signal, nullptr, 0U) != 0) {
            return false;
        }
        job.force_unknown = true;
        return true;
    }

    static auto close_terminal(Job &job) noexcept -> void {
        job.control.reset();
        job.pidfd.reset();
    }

    static auto wait_for_child_exit(const ProcessId child, int *const child_status) noexcept
        -> bool {
        for (;;) {
            const auto reaped = ::waitpid(child, child_status, 0);
            if (reaped == child) {
                return true;
            }
            if (reaped < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
    }

    static auto drain_notices(Job &job) noexcept -> void {
        std::array<std::byte, 1> notice{};
        for (;;) {
            const auto received =
                ::recv(job.control.get(), notice.data(), notice.size(), MSG_DONTWAIT);
            if (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            }
            if (received < 0 && errno == EINTR) {
                continue;
            }
            if (received == 1 && notice.front() == ready_notice) {
                continue;
            }
            if (received == 1 && notice.front() == cancel_acknowledgement &&
                job.status == ExecutorStatus::cancellation_pending) {
                job.cancellation_acknowledged = true;
                continue;
            }
            if (received == 0) {
                job.force_unknown = !job.cancellation_acknowledged;
                return;
            }
            if (!terminate(job)) {
                job.force_unknown = true;
            }
            job.control.reset();
            return;
        }
    }

    static auto collect_exit(Job &job) noexcept -> bool {
        pollfd waiter{.fd = job.pidfd.get(), .events = POLLIN, .revents = 0};
        const int ready = ::poll(&waiter, 1, 0);
        if (ready < 0 && errno == EINTR) {
            return false;
        }
        if (ready < 0) {
            static_cast<void>(terminate(job));
            int ignored{};
            static_cast<void>(wait_for_child_exit(job.child, &ignored));
            job.status = ExecutorStatus::unknown;
            close_terminal(job);
            return true;
        }
        const auto readable = std::bit_and<short>{}(waiter.revents, static_cast<short>(POLLIN));
        if (ready == 0 || readable == 0) {
            return false;
        }
        int child_status{};
        if (!wait_for_child_exit(job.child, &child_status)) {
            static_cast<void>(terminate(job));
            int ignored{};
            static_cast<void>(wait_for_child_exit(job.child, &ignored));
            job.status = ExecutorStatus::unknown;
            close_terminal(job);
            return true;
        }
        job.status = !job.force_unknown && job.cancellation_acknowledged && child_status == 0
                         ? ExecutorStatus::not_started
                         : ExecutorStatus::unknown;
        close_terminal(job);
        return true;
    }

    static auto reap_ready_jobs(std::map<std::array<std::byte, 16>, Job> &jobs) noexcept -> void {
        for (auto &[request_id, job] : jobs) {
            static_cast<void>(request_id);
            if (!active_status(job.status)) {
                continue;
            }
            drain_notices(job);
            static_cast<void>(collect_exit(job));
        }
    }

    std::size_t maximum_workers{};
    std::map<std::array<std::byte, 16>, Job> jobs;
};

BrokerExecutorSupervisor::BrokerExecutorSupervisor(std::unique_ptr<Impl> impl)
    : impl_{std::move(impl)} {}

BrokerExecutorSupervisor::~BrokerExecutorSupervisor() {
    for (auto &[request_id, job] : impl_->jobs) {
        static_cast<void>(request_id);
        if (!active_status(job.status) || !job.pidfd.valid()) {
            continue;
        }
        (void)::syscall(SYS_pidfd_send_signal, job.pidfd.get(), forced_termination_signal, nullptr,
                        0U);
        int ignored{};
        static_cast<void>(Impl::wait_for_child_exit(job.child, &ignored));
        job.status = ExecutorStatus::unknown;
    }
}

auto BrokerExecutorSupervisor::create(const std::size_t maximum_workers)
    -> Result<std::unique_ptr<BrokerExecutorSupervisor>> {
    if (maximum_workers == 0U || maximum_workers > maximum_supervised_workers) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<BrokerExecutorSupervisor>(std::make_unique<Impl>(maximum_workers));
}

auto BrokerExecutorSupervisor::active_count() const noexcept -> std::size_t {
    std::size_t count{};
    for (const auto &[request_id, job] : impl_->jobs) {
        static_cast<void>(request_id);
        if (active_status(job.status)) {
            ++count;
        }
    }
    return count;
}

auto BrokerExecutorSupervisor::spawn(const RequestId &request_id) -> Result<void> {
    Impl::reap_ready_jobs(impl_->jobs);
    const auto key = id_key(request_id);
    if (impl_->jobs.contains(key) || impl_->jobs.size() >= maximum_retained_jobs ||
        active_count() >= impl_->maximum_workers) {
        return std::unexpected{Error::denied};
    }
    const auto [job_iterator, inserted] = impl_->jobs.try_emplace(key);
    if (!inserted) {
        return std::unexpected{Error::denied};
    }
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        impl_->jobs.erase(job_iterator);
        return std::unexpected{Error::unavailable};
    }
    Descriptor parent{std::exchange(sockets[0], -1)};
    Descriptor child{std::exchange(sockets[1], -1)};
    std::array<int, 1> pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    child_settings.pidfd = std::bit_cast<std::uintptr_t>(pidfd_storage.data());
    child_settings.exit_signal = static_cast<std::uint64_t>(child_exit_signal);
    const long spawned = ::syscall(SYS_clone3, &child_settings, sizeof(child_settings));
    if (spawned == 0) {
        parent.reset();
        child_main(child.get());
    }
    child.reset();
    Descriptor pidfd{std::exchange(pidfd_storage.front(), -1)};
    if (spawned < 0 || spawned > std::numeric_limits<ProcessId>::max() || !pidfd.valid()) {
        parent.reset();
        if (spawned > 0) {
            int ignored{};
            static_cast<void>(Impl::wait_for_child_exit(static_cast<ProcessId>(spawned), &ignored));
        }
        impl_->jobs.erase(job_iterator);
        return std::unexpected{Error::unavailable};
    }
    if (!set_nonblocking(parent.get())) {
        (void)::syscall(SYS_pidfd_send_signal, pidfd.get(), forced_termination_signal, nullptr, 0U);
        int ignored{};
        static_cast<void>(Impl::wait_for_child_exit(static_cast<ProcessId>(spawned), &ignored));
        impl_->jobs.erase(job_iterator);
        return std::unexpected{Error::unavailable};
    }
    job_iterator->second.control = std::move(parent);
    job_iterator->second.pidfd = std::move(pidfd);
    job_iterator->second.child = static_cast<ProcessId>(spawned);
    return {};
}

auto BrokerExecutorSupervisor::cancel(const RequestId &request_id) -> Result<void> {
    const auto found = impl_->jobs.find(id_key(request_id));
    if (found == impl_->jobs.end() || !active_status(found->second.status)) {
        return std::unexpected{Error::denied};
    }
    if (found->second.status == ExecutorStatus::cancellation_pending) {
        return {};
    }
    const std::array<std::byte, 1> command{cancel_command};
    if (::send(found->second.control.get(), command.data(), command.size(), MSG_NOSIGNAL) != 1) {
        if (!terminate_unresponsive(request_id).has_value()) {
            found->second.force_unknown = true;
        }
        return std::unexpected{Error::unavailable};
    }
    found->second.status = ExecutorStatus::cancellation_pending;
    return {};
}

auto BrokerExecutorSupervisor::terminate_unresponsive(const RequestId &request_id) -> Result<void> {
    const auto found = impl_->jobs.find(id_key(request_id));
    if (found == impl_->jobs.end() || !active_status(found->second.status) ||
        !found->second.pidfd.valid()) {
        return std::unexpected{Error::denied};
    }
    if (!Impl::terminate(found->second)) {
        return std::unexpected{Error::unavailable};
    }
    Impl::drain_notices(found->second);
    static_cast<void>(Impl::collect_exit(found->second));
    return {};
}

auto BrokerExecutorSupervisor::status(const RequestId &request_id) -> Result<ExecutorStatus> {
    const auto found = impl_->jobs.find(id_key(request_id));
    if (found == impl_->jobs.end()) {
        return std::unexpected{Error::invalid_input};
    }
    Impl::Job &job = found->second;
    if (!active_status(job.status)) {
        return job.status;
    }
    Impl::drain_notices(job);
    static_cast<void>(Impl::collect_exit(job));
    return job.status;
}

auto BrokerExecutorSupervisor::retire_after_outcome_persisted(const RequestId &request_id,
                                                              OutcomeStore &outcomes)
    -> Result<void> {
    const auto found = impl_->jobs.find(id_key(request_id));
    if (found == impl_->jobs.end()) {
        return std::unexpected{Error::denied};
    }
    Impl::drain_notices(found->second);
    static_cast<void>(Impl::collect_exit(found->second));
    if (active_status(found->second.status)) {
        return std::unexpected{Error::denied};
    }
    const auto durable = outcomes.query(request_id);
    if (!durable.has_value()) {
        return std::unexpected{durable.error()};
    }
    if (std::holds_alternative<Unknown>(durable->outcome)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    impl_->jobs.erase(found);
    return {};
}

} // namespace omarchy::privilege
