#include "outcomes.hpp"
#include "types.hpp"

#include <barrier>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

constexpr int marker_descriptor{3};

[[nodiscard]] auto marker_write_failed() -> bool & {
    static bool failed{};
    return failed;
}

[[nodiscard]] auto activate_marker_channel(const uid_t owner) -> bool {
    struct stat metadata{};
    const int access = ::fcntl(marker_descriptor, F_GETFL);
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: unsigned conversion preserves flag bits; negative errors are rejected
    // before use. F_GETFD returns only FD_CLOEXEC, which fits int.
    const auto access_bits = static_cast<unsigned int>(access);
    const auto fd_bits = static_cast<unsigned int>(flags);
    if (access < 0 || flags < 0 || ::fstat(marker_descriptor, &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != owner || metadata.st_nlink != 0 ||
        (metadata.st_mode & 07777U) != 0600U || metadata.st_size != 0 ||
        ((access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_WRONLY) &&
         (access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_RDWR))) {
        return false;
    }
    return ::fcntl(marker_descriptor, F_SETFD,
                   static_cast<int>(fd_bits | static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

auto emit(const std::string_view name) -> void {
    const std::string record = "OMARCHY_PRIVILEGE_LAB " + std::string{name} + " passed\n";
    std::size_t written{};
    while (written < record.size()) {
        const auto count =
            ::write(marker_descriptor, record.data() + written, record.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            marker_write_failed() = true;
            std::cerr << "outcome marker write failed\n";
            return;
        }
        // INVARIANT: a positive write count fits the remaining record length.
        written += static_cast<std::size_t>(count);
    }
}

[[nodiscard]] auto marker_probe_enabled() -> bool {
    const char *const enabled = ::getenv("OMARCHY_PRIVILEGE_MARKER_PROBE");
    return ::geteuid() != 0 && enabled != nullptr && std::string_view{enabled} == "1";
}

[[nodiscard]] auto marker_probe() -> int {
    if (!activate_marker_channel(::geteuid())) {
        return EXIT_FAILURE;
    }
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: nonnegative descriptor flags preserve their bits as unsigned int.
    if (flags < 0 ||
        (static_cast<unsigned int>(flags) & static_cast<unsigned int>(FD_CLOEXEC)) == 0U) {
        return EXIT_FAILURE;
    }
    emit("native_marker");
    if (marker_write_failed()) {
        return EXIT_FAILURE;
    }
    const auto child = ::fork();
    if (child < 0) {
        return EXIT_FAILURE;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
        const bool blocked =
            ::write(marker_descriptor, forged.data(), forged.size()) < 0 && errno == EBADF;
        const bool printed =
            std::cmp_equal(::write(STDOUT_FILENO, forged.data(), forged.size()), forged.size());
        _exit(blocked && printed ? 0 : 1);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

[[nodiscard]] auto request(const unsigned char first) -> privilege::RequestId {
    privilege::RequestId id{};
    id.value.front() = static_cast<std::byte>(first);
    return id;
}

[[nodiscard]] auto is_guest() -> bool {
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::ifstream product{"/sys/class/dmi/id/product_name"};
    std::string marker_value;
    std::string product_value;
    return std::getline(marker, marker_value) && std::getline(product, product_value) &&
           marker_value == "omarchy-privilege-lab-v1" && product_value == "PrivilegeLab";
}

struct Cleanup final {
    std::filesystem::path path;
    explicit Cleanup(std::filesystem::path value) : path{std::move(value)} {}
    Cleanup(const Cleanup &) = delete;
    auto operator=(const Cleanup &) -> Cleanup & = delete;
    Cleanup(Cleanup &&) = delete;
    auto operator=(Cleanup &&) -> Cleanup & = delete;
    ~Cleanup() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

enum class CrashStage { prepared, committed, executed };

[[nodiscard]] auto crash_case(const std::filesystem::path &root, const privilege::RequestId &id,
                              const CrashStage stage) -> bool {
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        auto store = privilege::OutcomeStore::open(root);
        if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
            _exit(1);
        }
        if (stage != CrashStage::prepared && !(*store)->commit(id).has_value()) {
            _exit(1);
        }
        if (stage == CrashStage::executed) {
            char program[] = "/usr/bin/true";
            char name[] = "true";
            char *const arguments[] = {name, nullptr};
            char *const environment[] = {nullptr};
            (void)::execve(program, arguments, environment);
            _exit(1);
        }
        _exit(0);
    }
    int status{};
    if (::waitpid(child, &status, 0) != child || status != 0) {
        return false;
    }
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value()) {
        return false;
    }
    const auto result = (*store)->query(id);
    if (!result.has_value()) {
        return false;
    }
    return stage == CrashStage::prepared
               ? std::holds_alternative<privilege::NotStarted>(result->outcome)
               : std::holds_alternative<privilege::Committed>(result->outcome);
}

[[nodiscard]] auto race_case(const std::filesystem::path &root, const privilege::RequestId &id)
    -> bool {
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        return false;
    }
    std::barrier start{3};
    privilege::Result<privilege::ExecutionResult> committed{};
    privilege::Result<privilege::ExecutionResult> cancelled{};
    std::thread commit_thread{[&] {
        start.arrive_and_wait();
        committed = (*store)->commit(id);
    }};
    std::thread cancel_thread{[&] {
        start.arrive_and_wait();
        cancelled = (*store)->cancel(id);
    }};
    start.arrive_and_wait();
    commit_thread.join();
    cancel_thread.join();
    const auto result = (*store)->query(id);
    if (!result.has_value() || !cancelled.has_value()) {
        return false;
    }
    if (std::holds_alternative<privilege::NotStarted>(result->outcome)) {
        return !committed.has_value() &&
               std::holds_alternative<privilege::NotStarted>(cancelled->outcome);
    }
    return committed.has_value() && std::holds_alternative<privilege::Committed>(result->outcome) &&
           std::holds_alternative<privilege::Committed>(cancelled->outcome);
}

[[nodiscard]] auto corruption_case(const std::filesystem::path &root,
                                   const privilege::RequestId &id) -> bool {
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        return false;
    }
    const std::filesystem::path record = root / ("o-06" + std::string(30U, '0'));
    {
        std::ofstream corrupted{record, std::ios::trunc};
        corrupted << "corrupt";
    }
    const auto corrupt = (*store)->query(id);
    const bool refused = !(*store)->commit(id).has_value();
    std::filesystem::remove(record);
    const auto missing = (*store)->query(id);
    return corrupt.has_value() && missing.has_value() && refused &&
           std::holds_alternative<privilege::Unknown>(corrupt->outcome) &&
           std::holds_alternative<privilege::Unknown>(missing->outcome);
}

[[nodiscard]] auto lifecycle(const std::filesystem::path &root) -> bool {
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value()) {
        return false;
    }
    const auto id = request(1U);
    const auto absent = (*store)->query(id);
    if (!absent.has_value() || !std::holds_alternative<privilege::Unknown>(absent->outcome)) {
        return false;
    }
    if (!(*store)->record_prepared(id).has_value()) {
        return false;
    }
    auto prepared = (*store)->query(id);
    if (!prepared.has_value() ||
        !std::holds_alternative<privilege::NotStarted>(prepared->outcome)) {
        return false;
    }
    auto committed = (*store)->commit(id);
    if (!committed.has_value() ||
        !std::holds_alternative<privilege::Committed>(committed->outcome)) {
        return false;
    }
    auto cancellation = (*store)->cancel(id);
    if (!cancellation.has_value() ||
        std::holds_alternative<privilege::NotStarted>(cancellation->outcome)) {
        return false;
    }
    store->reset();
    auto reopened = privilege::OutcomeStore::open(root);
    if (!reopened.has_value()) {
        return false;
    }
    auto durable = (*reopened)->query(id);
    if (!durable.has_value() || std::holds_alternative<privilege::NotStarted>(durable->outcome)) {
        return false;
    }
    auto finished = (*reopened)->finish(id, privilege::Exited{.status = 17});
    if (!finished.has_value()) {
        return false;
    }
    const auto *const terminal = std::get_if<privilege::Finished>(&finished->outcome);
    if (terminal == nullptr) {
        return false;
    }
    const auto *const exit = std::get_if<privilege::Exited>(&terminal->termination());
    if (exit == nullptr || exit->status != 17) {
        return false;
    }
    reopened->reset();
    auto again = privilege::OutcomeStore::open(root);
    auto result = again.has_value() ? (*again)->query(id)
                                    : privilege::Result<privilege::ExecutionResult>{
                                          std::unexpected{privilege::Error::unavailable}};
    const bool persisted =
        result.has_value() && std::holds_alternative<privilege::Finished>(result->outcome);
    if (again.has_value()) {
        again->reset();
    }
    return persisted;
}

[[nodiscard]] auto test_guest_store() -> bool {
    if (::geteuid() != 0 || !is_guest()) {
        return false;
    }
    const std::filesystem::path parent{"/var/lib/omarchy-privilege-lab"};
    if (::mkdir(parent.c_str(), 0700) != 0 && !std::filesystem::is_directory(parent)) {
        return false;
    }
    const std::filesystem::path root =
        parent / ("outcomes-" + std::to_string(::getpid()) + "-" +
                  std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{root};
    std::ofstream const nobackup{root / ".nobackup"};
    if (!nobackup || !lifecycle(root)) {
        return false;
    }
    emit("committed_result_never_becomes_not_started");
    if (!crash_case(root, request(2U), CrashStage::prepared)) {
        return false;
    }
    emit("crash_before_commit_is_not_started");
    if (!crash_case(root, request(3U), CrashStage::committed)) {
        return false;
    }
    emit("crash_after_commit_remains_committed");
    if (!crash_case(root, request(4U), CrashStage::executed)) {
        return false;
    }
    emit("exec_before_response_remains_committed");
    if (!race_case(root, request(5U))) {
        return false;
    }
    emit("cancel_commit_race_linearized");
    if (!corruption_case(root, request(6U))) {
        return false;
    }
    emit("missing_or_corrupt_outcome_is_unknown");
    return true;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "marker-probe" && marker_probe_enabled()) {
        return marker_probe();
    }
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        if (::geteuid() != 0 || !is_guest() || !activate_marker_channel(0) || !test_guest_store() ||
            marker_write_failed()) {
            std::cerr << "guest outcome persistence failed\n";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
    if (argc != 1) {
        return EXIT_FAILURE;
    }
    const auto unavailable = privilege::OutcomeStore::open("/tmp/outcomes-test-untrusted");
    if (unavailable.has_value()) {
        std::cerr << "unprivileged caller opened root outcome store\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
