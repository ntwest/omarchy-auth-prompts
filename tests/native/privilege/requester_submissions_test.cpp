#include "requester_submissions.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto unprivileged_refusal() -> bool {
    const auto store = privilege::RequesterSubmissionStore::open("/tmp/requester-submissions");
    return !store.has_value() && store.error() == privilege::Error::denied;
}

[[nodiscard]] auto emit_guest_marker() -> bool {
    constexpr int marker_descriptor{3};
    constexpr std::string_view marker{"OMARCHY_PRIVILEGE_LAB requester_submission_ledger passed\n"};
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
        // INVARIANT: a positive write count fits the remaining marker bytes.
        written += static_cast<std::size_t>(count);
    }
    return true;
}

struct Cleanup final {
    explicit Cleanup(std::filesystem::path path) : path_{std::move(path)} {}
    Cleanup(const Cleanup &) = delete;
    auto operator=(const Cleanup &) -> Cleanup & = delete;
    Cleanup(Cleanup &&) = delete;
    auto operator=(Cleanup &&) -> Cleanup & = delete;
    ~Cleanup() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

  private:
    std::filesystem::path path_;
};

[[nodiscard]] auto submission(const unsigned char id) -> privilege::RequesterSubmission {
    privilege::RequesterSubmission result{};
    result.request_id.value.front() = static_cast<std::byte>(id);
    result.route_id.value.front() = std::byte{9};
    result.requester_uid = 1000U;
    result.target_broker.pinned_key = {
        std::byte{'t'}, std::byte{'a'}, std::byte{'r'},
        std::byte{'g'}, std::byte{'e'}, std::byte{'t'},
    };
    result.original_caller = {.uid = 1000U, .pid = 1234, .start_identity = 99U};
    result.requester_cgroup_identity = 7U;
    result.invocation_digest = {.value = privilege::Bytes(32U, std::byte{4})};
    result.target_boot_identity = {.value = {std::byte{5}}};
    result.policy_generation = 7U;
    return result;
}

[[nodiscard]] auto same(const privilege::RequesterSubmission &left,
                        const privilege::RequesterSubmission &right) -> bool {
    return left.request_id.value == right.request_id.value &&
           left.route_id.value == right.route_id.value &&
           left.requester_uid == right.requester_uid &&
           left.target_broker.pinned_key == right.target_broker.pinned_key &&
           left.original_caller.uid == right.original_caller.uid &&
           left.original_caller.pid == right.original_caller.pid &&
           left.original_caller.start_identity == right.original_caller.start_identity &&
           left.requester_cgroup_identity == right.requester_cgroup_identity &&
           left.invocation_digest.value == right.invocation_digest.value &&
           left.target_boot_identity.value == right.target_boot_identity.value &&
           left.policy_generation == right.policy_generation;
}

[[nodiscard]] auto record_name(const unsigned char id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{"s-"};
    result.push_back(digits[id >> 4U]);
    result.push_back(digits[id & 0x0fU]);
    result.append(30U, '0');
    return result;
}

[[nodiscard]] auto truncate_record(const std::filesystem::path &path) -> bool {
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
    return descriptor >= 0 && ::close(descriptor) == 0;
}

[[nodiscard]] auto corrupt_record(const std::filesystem::path &path) -> bool {
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    const unsigned char value{0x55U};
    const bool written = ::pwrite(descriptor, &value, 1U, 0) == 1;
    return ::close(descriptor) == 0 && written;
}

[[nodiscard]] auto create_entry(const std::filesystem::path &directory, const std::string_view name)
    -> bool {
    const std::filesystem::path path = directory / name;
    const int descriptor =
        ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    return descriptor >= 0 && ::close(descriptor) == 0;
}

[[nodiscard]] auto fill_entries(const std::filesystem::path &directory, const std::size_t count)
    -> bool {
    for (std::size_t index{}; index < count; ++index) {
        if (!create_entry(directory, "entry-" + std::to_string(index))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto durable_capacity_refuses_new_entries(const std::filesystem::path &parent)
    -> bool {
    const auto directory = parent / ("requester-submission-capacity-" + std::to_string(::getpid()));
    if (::mkdir(directory.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{directory};
    constexpr std::size_t ordinary_entries{
        privilege::RequesterSubmissionStore::maximum_entries - 3U,
    };
    if (!create_entry(directory, ".nobackup") || !fill_entries(directory, ordinary_entries) ||
        !create_entry(directory, "p-stale") || !create_entry(directory, "t-stale")) {
        return false;
    }
    auto exact = privilege::RequesterSubmissionStore::open(directory);
    if (!exact.has_value()) {
        return false;
    }
    const auto record_refused = (*exact)->record(submission(6U));
    exact->reset();
    if (!create_entry(directory, "entry-over-limit")) {
        return false;
    }
    const auto reopened = privilege::RequesterSubmissionStore::open(directory);

    const auto repeated_directory =
        parent / ("requester-submission-repeated-capacity-" + std::to_string(::getpid()));
    if (::mkdir(repeated_directory.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup repeated_cleanup{repeated_directory};
    if (!create_entry(repeated_directory, ".nobackup") ||
        !fill_entries(repeated_directory,
                      privilege::RequesterSubmissionStore::maximum_entries - 2U)) {
        return false;
    }
    auto repeated = privilege::RequesterSubmissionStore::open(repeated_directory);
    if (!repeated.has_value()) {
        return false;
    }
    const auto final_slot = submission(7U);
    const auto record_at_final_slot = (*repeated)->record(final_slot);
    const auto origin_after_final_slot = (*repeated)->reserve_origin_proof(final_slot.request_id);
    return !record_refused.has_value() && record_refused.error() == privilege::Error::denied &&
           !reopened.has_value() && reopened.error() == privilege::Error::denied &&
           record_at_final_slot.has_value() && !origin_after_final_slot.has_value() &&
           origin_after_final_slot.error() == privilege::Error::denied;
}

[[nodiscard]] auto guest_case() -> bool {
    const std::filesystem::path parent{"/var/lib/omarchy-privilege-lab"};
    if (::mkdir(parent.c_str(), 0700) != 0 && !std::filesystem::is_directory(parent)) {
        return false;
    }
    const auto root = parent / ("requester-submissions-" + std::to_string(::getpid()));
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{root};
    const auto first = submission(1U);
    auto store = privilege::RequesterSubmissionStore::open(root);
    if (!store.has_value() || !(*store)->record(first).has_value()) {
        return false;
    }
    const auto duplicate = (*store)->record(first);
    const auto origin_reserved = (*store)->reserve_origin_proof(first.request_id);
    const auto origin_reserved_again = (*store)->reserve_origin_proof(first.request_id);
    const auto loaded = (*store)->lookup(first.request_id);
    auto invalid = submission(9U);
    invalid.original_caller.pid = 0;
    const auto invalid_result = (*store)->record(invalid);
    const auto truncated = submission(3U);
    const auto corrupt = submission(4U);
    if (!(*store)->record(truncated).has_value() || !(*store)->record(corrupt).has_value() ||
        !truncate_record(root / record_name(3U)) || !corrupt_record(root / record_name(4U))) {
        return false;
    }
    const auto truncated_lookup = (*store)->lookup(truncated.request_id);
    const auto corrupt_lookup = (*store)->lookup(corrupt.request_id);
    store->reset();
    auto reopened = privilege::RequesterSubmissionStore::open(root);
    const auto durable = reopened.has_value()
                             ? (*reopened)->lookup(first.request_id)
                             : privilege::Result<std::optional<privilege::RequesterSubmission>>{
                                   std::unexpected{privilege::Error::unavailable}};
    const auto second = submission(2U);
    const int symlinked =
        ::symlink("/etc/passwd", (root / "s-02000000000000000000000000000000").c_str());
    const auto symlink_lookup =
        reopened.has_value() ? (*reopened)->lookup(second.request_id)
                             : privilege::Result<std::optional<privilege::RequesterSubmission>>{
                                   std::unexpected{privilege::Error::unavailable}};
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        const auto inherited = (*reopened)->lookup(first.request_id);
        _exit(!inherited.has_value() && inherited.error() == privilege::Error::denied ? 0 : 1);
    }
    int child_status{};
    const bool inherited_denied = ::waitpid(child, &child_status, 0) == child && child_status == 0;
    reopened->reset();
    const int chmod_result = ::chmod(root.c_str(), 0770);
    const auto writable = privilege::RequesterSubmissionStore::open(root);
    return !duplicate.has_value() && duplicate.error() == privilege::Error::denied &&
           origin_reserved.has_value() && !origin_reserved_again.has_value() &&
           origin_reserved_again.error() == privilege::Error::denied &&
           !invalid_result.has_value() &&
           invalid_result.error() == privilege::Error::invalid_input && loaded.has_value() &&
           loaded->has_value() && same(**loaded, first) && durable.has_value() &&
           durable->has_value() && same(**durable, first) && !truncated_lookup.has_value() &&
           truncated_lookup.error() == privilege::Error::denied && !corrupt_lookup.has_value() &&
           corrupt_lookup.error() == privilege::Error::denied && symlinked == 0 &&
           !symlink_lookup.has_value() && symlink_lookup.error() == privilege::Error::denied &&
           inherited_denied && chmod_result == 0 && !writable.has_value() &&
           writable.error() == privilege::Error::denied &&
           durable_capacity_refuses_new_entries(parent);
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        return ::geteuid() == 0 && guest_case() && emit_guest_marker() ? EXIT_SUCCESS
                                                                       : EXIT_FAILURE;
    }
    if (argc != 1) {
        return EXIT_FAILURE;
    }
    if (!unprivileged_refusal()) {
        std::cerr << "unprivileged requester-submission store opened\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
