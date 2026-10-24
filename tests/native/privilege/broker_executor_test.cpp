#include "broker_executor.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstddef>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <sys/syscall.h>
#include <system_error>
#include <thread>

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

extern "C" long real_syscall(long number, ...) asm("__real_syscall");
extern "C" long wrapped_syscall(long number, ...) asm("__wrap_syscall");
extern "C" int real_fcntl(int descriptor, int operation, ...) asm("__real_fcntl");
extern "C" int wrapped_fcntl(int descriptor, int operation, ...) asm("__wrap_fcntl");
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

auto durable_outcome_retirement_bounds_completed_jobs_test() -> bool {
    auto supervisor = privilege::BrokerExecutorSupervisor::create(1U);
    if (!check(supervisor.has_value(), "retirement supervisor creates")) {
        return false;
    }
    for (unsigned int sequence{1U}; sequence <= 32U; ++sequence) {
        const auto request = id(static_cast<std::byte>(sequence));
        if (!check((*supervisor)->spawn(request).has_value(),
                   "next job starts after prior durable outcome retirement") ||
            !check((*supervisor)->cancel(request).has_value(),
                   "repeated cancellation is delivered") ||
            !check(wait_for(**supervisor, request, privilege::ExecutorStatus::not_started),
                   "repeated cancellation is acknowledged")) {
            return false;
        }
        const auto blocked = id(static_cast<std::byte>(sequence + 64U));
        if (!check(!(*supervisor)->spawn(blocked).has_value(),
                   "completed job retains capacity until outcome is durable") ||
            !check((*supervisor)->retire_after_outcome_persisted(request).has_value(),
                   "durably recorded outcome retires completed job")) {
            return false;
        }
    }
    return true;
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
                       crash_and_missing_ack_test() && cleanup_test();
    return valid ? 0 : 1;
}
