#include "outcomes.hpp"
#include "types.hpp"

#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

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
    std::cout << "OMARCHY_PRIVILEGE_LAB committed_result_never_becomes_not_started passed\n";
    if (!crash_case(root, request(2U), CrashStage::prepared)) {
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB crash_before_commit_is_not_started passed\n";
    if (!crash_case(root, request(3U), CrashStage::committed)) {
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB crash_after_commit_remains_committed passed\n";
    if (!crash_case(root, request(4U), CrashStage::executed)) {
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB exec_before_response_remains_committed passed\n";
    if (!race_case(root, request(5U))) {
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB cancel_commit_race_linearized passed\n";
    if (!corruption_case(root, request(6U))) {
        return false;
    }
    std::cout << "OMARCHY_PRIVILEGE_LAB missing_or_corrupt_outcome_is_unknown passed\n";
    return true;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        if (!test_guest_store()) {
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
