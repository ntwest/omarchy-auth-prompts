#include "broker_executor.hpp"
#include "outcomes.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>

#include <sched.h>
#include <unistd.h>
namespace privilege = omarchy::privilege;

namespace {

auto fail_clone3() -> bool & {
    static bool enabled{};
    return enabled;
}

auto fail_fcntl() -> bool & {
    static bool enabled{};
    return enabled;
}

auto interrupt_next_waitpid() -> bool & {
    static bool enabled{};
    return enabled;
}

extern "C" long real_syscall(long number, ...) asm("__real_syscall");
extern "C" long wrapped_syscall(long number, ...) asm("__wrap_syscall");
extern "C" int real_fcntl(int descriptor, int operation, ...) asm("__real_fcntl");
extern "C" int wrapped_fcntl(int descriptor, int operation, ...) asm("__wrap_fcntl");
using WaitResult = decltype(::waitpid(0, nullptr, 0));
extern "C" WaitResult real_waitpid(WaitResult child, int *status,
                                   int options) asm("__real_waitpid");
extern "C" WaitResult wrapped_waitpid(WaitResult child, int *status,
                                      int options) asm("__wrap_waitpid");
extern "C" long wrapped_syscall(long number, ...) {
    va_list arguments;
    va_start(arguments, number);
    if (number == SYS_clone3) {
        const void *const settings = va_arg(arguments, const void *);
        const std::size_t size = va_arg(arguments, std::size_t);
        va_end(arguments);
        if (fail_clone3()) {
            errno = EMFILE;
            return -1;
        }
        return real_syscall(number, settings, size);
    }
    if (number == SYS_close_range) {
        const unsigned int first = va_arg(arguments, unsigned int);
        const unsigned int last = va_arg(arguments, unsigned int);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        return real_syscall(number, first, last, flags);
    }
    if (number == SYS_pidfd_send_signal) {
        const int descriptor = va_arg(arguments, int);
        const int signal = va_arg(arguments, int);
        const void *const info = va_arg(arguments, const void *);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        return real_syscall(number, descriptor, signal, info, flags);
    }
    if (number == SYS_renameat2) {
        const int old_directory = va_arg(arguments, int);
        const char *const old_name = va_arg(arguments, const char *);
        const int new_directory = va_arg(arguments, int);
        const char *const new_name = va_arg(arguments, const char *);
        const unsigned int flags = va_arg(arguments, unsigned int);
        va_end(arguments);
        return real_syscall(number, old_directory, old_name, new_directory, new_name, flags);
    }
    va_end(arguments);
    std::abort();
}

extern "C" int wrapped_fcntl(int descriptor, int operation, ...) {
    va_list arguments;
    va_start(arguments, operation);
    if (fail_fcntl()) {
        va_end(arguments);
        errno = EMFILE;
        return -1;
    }
    if (operation == F_SETFL) {
        const int flags = va_arg(arguments, int);
        va_end(arguments);
        return real_fcntl(descriptor, operation, flags);
    }
    va_end(arguments);
    return real_fcntl(descriptor, operation);
}

extern "C" WaitResult wrapped_waitpid(WaitResult child, int *status, int options) {
    if (interrupt_next_waitpid()) {
        interrupt_next_waitpid() = false;
        errno = EINTR;
        return -1;
    }
    return real_waitpid(child, status, options);
}

auto check(const bool condition, const char *const message) -> bool {
    if (!condition) {
        std::cerr << "failed: " << message << '\n';
    }
    return condition;
}

auto id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId request;
    request.value.front() = first;
    return request;
}

auto descriptor_count() -> std::optional<std::size_t> {
    std::error_code error;
    std::size_t count{};
    for (std::filesystem::directory_iterator iterator{"/proc/self/fd", error};
         !error && iterator != std::filesystem::directory_iterator{}; iterator.increment(error)) {
        ++count;
    }
    return error ? std::optional<std::size_t>{} : std::optional<std::size_t>{count};
}

auto has_no_unreaped_children() -> bool {
    int ignored{};
    const auto result = ::waitpid(-1, &ignored, 0);
    return result < 0 && errno == ECHILD;
}

auto write_text_file(const std::filesystem::path &path, const std::string_view contents) -> bool {
    std::ofstream output{path};
    output << contents;
    return output.good();
}

auto write_namespace_mapping(const char *const path, const unsigned long identifier) -> bool {
    return write_text_file(path, "0 " + std::to_string(identifier) + " 1\n");
}

auto enter_isolated_root(const std::filesystem::path &root)
    -> privilege::Result<privilege::VerifiedBootIdentity> {
    const unsigned long uid = ::getuid();
    const unsigned long gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0 || !write_text_file("/proc/self/setgroups", "deny\n") ||
        !write_namespace_mapping("/proc/self/uid_map", uid) ||
        !write_namespace_mapping("/proc/self/gid_map", gid)) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto boot_identity = privilege::OutcomeStore::capture_boot_identity();
    if (!boot_identity.has_value() || ::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", root.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0 ||
        ::chroot(root.c_str()) != 0 || ::chdir("/") != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    if (::mkdir("/outcomes", 0700) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return *boot_identity;
}

auto wait_for(privilege::BrokerExecutorSupervisor &supervisor, const privilege::RequestId &request,
              const privilege::ExecutorStatus expected) -> bool {
    for (unsigned int attempt{}; attempt < 100U; ++attempt) {
        const auto status = supervisor.status(request);
        if (status.has_value() && *status == expected) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return false;
}

auto saturation_and_duplicate_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "supervisor creates")) {
        return false;
    }
    const auto first = id(std::byte{1});
    const auto second = id(std::byte{2});
    return check((*supervisor)->spawn(first).has_value(), "first worker starts") &&
           check((*supervisor)->status(first) == privilege::ExecutorStatus::pending,
                 "fresh worker has no inferred execution result") &&
           check(!(*supervisor)->spawn(first).has_value(), "duplicate request is refused") &&
           check(!(*supervisor)->spawn(second).has_value(), "worker limit is enforced") &&
           check((*supervisor)->cancel(first).has_value(), "cancellation is delivered") &&
           check(wait_for(**supervisor, first, privilege::ExecutorStatus::not_started),
                 "acknowledged cancellation becomes not-started");
}

auto durable_outcome_retirement_worker(const privilege::VerifiedBootIdentity &boot_identity)
    -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "retirement supervisor creates")) {
        return false;
    }
    const auto missing_boot_identity = privilege::OutcomeStore::open("/outcomes");
    const privilege::OutcomeRetentionPolicy policy{
        .verified_boot_identity = boot_identity,
    };
    auto outcomes = privilege::OutcomeStore::open("/outcomes", policy);
    if (!check(!missing_boot_identity.has_value(), "missing boot identity is refused") ||
        !check(outcomes.has_value(), "isolated outcome store opens")) {
        return false;
    }
    for (unsigned int sequence{1U}; sequence <= 16U; ++sequence) {
        const auto request = id(static_cast<std::byte>(sequence));
        if (!check((*outcomes)->record_prepared(request).has_value(), "outcome is prepared") ||
            !check((*supervisor)->spawn(request).has_value(), "next job starts") ||
            !check((*supervisor)->cancel(request).has_value(),
                   "repeated cancellation is delivered") ||
            !check(wait_for(**supervisor, request, privilege::ExecutorStatus::not_started),
                   "repeated cancellation is acknowledged")) {
            return false;
        }
    }
    const auto overflow = id(std::byte{17});
    if (!check((*outcomes)->record_prepared(overflow).has_value(),
               "overflow outcome is prepared") ||
        !check(!(*supervisor)->spawn(overflow).has_value(),
               "completed jobs cannot grow the bounded retention map") ||
        !check(!(*supervisor)
                    ->retire_after_outcome_persisted(id(std::byte{1}), **outcomes)
                    .has_value(),
               "prepared outcome cannot retire a completed job")) {
        return false;
    }
    return check((*outcomes)->cancel(id(std::byte{1})).has_value(),
                 "durable cancellation result is recorded") &&
           check((*supervisor)
                     ->retire_after_outcome_persisted(id(std::byte{1}), **outcomes)
                     .has_value(),
                 "confirmed durable outcome retires completed job") &&
           check((*supervisor)->spawn(overflow).has_value(),
                 "retired durable outcome releases bounded retention capacity");
}

auto durable_outcome_retirement_bounds_completed_jobs_test() -> bool {
    const std::filesystem::path root = std::filesystem::current_path() /
                                       ("broker-executor-outcomes-" + std::to_string(::getpid()));
    std::error_code error;
    if (!std::filesystem::create_directory(root, error) ||
        !write_text_file(root / ".nobackup", "")) {
        return false;
    }
    const auto child = ::fork();
    if (child == 0) {
        const auto boot_identity = enter_isolated_root(root);
        _exit(boot_identity.has_value() && durable_outcome_retirement_worker(*boot_identity)
                  ? EXIT_SUCCESS
                  : EXIT_FAILURE);
    }
    int status{};
    const bool child_succeeded = child > 0 && ::waitpid(child, &status, 0) == child && status == 0;
    std::filesystem::remove_all(root, error);
    return check(child_succeeded, "durable outcome retirement child succeeds");
}

auto atomic_pidfd_failure_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "pidfd failure supervisor creates")) {
        return false;
    }
    fail_clone3() = true;
    const auto result = (*supervisor)->spawn(id(std::byte{5}));
    fail_clone3() = false;
    return check(!result.has_value(), "clone3 pidfd acquisition failure is refused") &&
           check((*supervisor)->active_count() == 0U,
                 "failed clone leaves no live executor reservation");
}

auto pidfd_fcntl_failure_closes_descriptor_test() -> bool {
    const auto before = descriptor_count();
    if (!check(before.has_value(), "fcntl descriptor baseline is readable")) {
        return false;
    }
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "fcntl failure supervisor creates")) {
        return false;
    }
    fail_fcntl() = true;
    const auto result = (*supervisor)->spawn(id(std::byte{6}));
    fail_fcntl() = false;
    const auto after = descriptor_count();
    return check(!result.has_value(), "fcntl failure refuses the worker") &&
           check(after.has_value(), "fcntl descriptor result is readable") &&
           check(after.value_or(0U) == before.value_or(0U),
                 "fcntl failure closes the atomically acquired pidfd");
}

auto crash_and_missing_ack_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(2U);
    if (!check(supervisor.has_value(), "crash supervisor creates")) {
        return false;
    }
    const auto request = id(std::byte{3});
    return check((*supervisor)->spawn(request).has_value(), "crash worker starts") &&
           check((*supervisor)->terminate_unresponsive(request).has_value(),
                 "pidfd termination is accepted") &&
           check(wait_for(**supervisor, request, privilege::ExecutorStatus::unknown),
                 "missing child acknowledgement is unknown");
}

auto interrupted_wait_is_retried_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "interrupted wait supervisor creates")) {
        return false;
    }
    const auto request = id(std::byte{7});
    if (!check((*supervisor)->spawn(request).has_value(), "interrupted wait worker starts")) {
        return false;
    }
    interrupt_next_waitpid() = true;
    return check((*supervisor)->terminate_unresponsive(request).has_value(),
                 "interrupted wait termination is accepted") &&
           check(wait_for(**supervisor, request, privilege::ExecutorStatus::unknown),
                 "interrupted wait is retried before terminal cleanup") &&
           check(!interrupt_next_waitpid(), "interrupted wait injection was consumed") &&
           check(has_no_unreaped_children(), "interrupted wait cleanup leaves no zombie child");
}

auto admission_reaps_terminated_worker_without_status_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(2U);
    if (!check(supervisor.has_value(), "admission reaping supervisor creates")) {
        return false;
    }
    const auto first = id(std::byte{20});
    const auto second = id(std::byte{21});
    const auto third = id(std::byte{22});
    if (!check((*supervisor)->spawn(first).has_value(), "first admission reaping worker starts") ||
        !check((*supervisor)->spawn(second).has_value(),
               "second admission reaping worker starts") ||
        !check((*supervisor)->terminate_unresponsive(first).has_value(),
               "first worker is terminated with its pidfd")) {
        return false;
    }
    for (unsigned int attempt{}; attempt < 100U; ++attempt) {
        if ((*supervisor)->spawn(third).has_value()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    return check(false, "admission reaps a terminated worker without status polling");
}

auto cleanup_test() -> bool {
    const auto before = descriptor_count();
    if (!check(before.has_value(), "descriptor baseline is readable")) {
        return false;
    }
    const auto request = id(std::byte{4});
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "cleanup supervisor creates") ||
        !check((*supervisor)->spawn(request).has_value(), "cleanup worker starts")) {
        return false;
    }
    (*supervisor).reset();
    const auto after = descriptor_count();
    if (!check(after.has_value(), "descriptor result is readable after cleanup")) {
        return false;
    }
    return check(after.value_or(0U) == before.value_or(0U),
                 "supervisor cleanup leaves no parent descriptor leak");
}

} // namespace

auto main() -> int {
    const bool valid = !privilege::BrokerExecutorSupervisor::create(0U).has_value() &&
                       saturation_and_duplicate_test() && atomic_pidfd_failure_test() &&
                       durable_outcome_retirement_bounds_completed_jobs_test() &&
                       pidfd_fcntl_failure_closes_descriptor_test() &&
                       crash_and_missing_ack_test() && interrupted_wait_is_retried_test() &&
                       admission_reaps_terminated_worker_without_status_test() && cleanup_test();
    return valid ? 0 : 1;
}
