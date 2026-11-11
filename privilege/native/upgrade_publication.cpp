#include "upgrade_publication.hpp"

#include "types.hpp"
#include "upgrade_records.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
#include <filesystem>
#endif
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_evidence_bytes{std::size_t{1024U} * 1024U};
constexpr std::size_t maximum_temporary_name_attempts{16U};

enum class DirectorySecurity {
    safe_ancestor,
    canonical_state_parent,
    private_child,
};

#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
[[nodiscard]] auto active_test_faults() noexcept -> UpgradePublicationTestFaults *& {
    static thread_local UpgradePublicationTestFaults *faults{};
    return faults;
}

class TestFaultScope final {
  public:
    explicit TestFaultScope(UpgradePublicationTestFaults *const faults) noexcept
        : previous_{std::exchange(active_test_faults(), faults)} {}
    TestFaultScope(const TestFaultScope &) = delete;
    auto operator=(const TestFaultScope &) -> TestFaultScope & = delete;
    ~TestFaultScope() { active_test_faults() = previous_; }

  private:
    UpgradePublicationTestFaults *previous_;
};
#endif

[[nodiscard]] auto sync_descriptor(const int descriptor) -> bool {
#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
    auto *const faults = active_test_faults();
    if (faults != nullptr) {
        ++faults->fsync_calls;
        if (faults->fail_fsync_call == faults->fsync_calls) {
            return false;
        }
        struct stat metadata{};
        if (faults->fail_target_fsync && ::fstat(descriptor, &metadata) == 0 &&
            metadata.st_dev == faults->target_device && metadata.st_ino == faults->target_inode) {
            return false;
        }
    }
#endif
    return ::fsync(descriptor) == 0;
}

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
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

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = replacement;
    }

    int value_;
};

[[nodiscard]] auto operation_name(const GuardOperation operation) -> std::string_view {
    switch (operation) {
    case GuardOperation::inspect:
        return "inspect";
    case GuardOperation::close:
        return "close";
    case GuardOperation::advance:
        return "advance";
    case GuardOperation::cold:
        return "cold";
    case GuardOperation::retire:
        return "retire";
    case GuardOperation::reconcile:
        return "reconcile";
    }
    return {};
}

[[nodiscard]] auto lower_hex(const std::string_view value) -> bool {
    return value.size() == 64U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto directory_metadata_is_valid(const struct stat &metadata,
                                               const DirectorySecurity security,
                                               const uid_t expected_uid) -> bool {
    if (!S_ISDIR(metadata.st_mode) || metadata.st_uid != expected_uid) {
        return false;
    }
    switch (security) {
    case DirectorySecurity::safe_ancestor:
        return (metadata.st_mode & 0022U) == 0U;
    case DirectorySecurity::canonical_state_parent:
        return (metadata.st_mode & 07777U) == 0755U;
    case DirectorySecurity::private_child:
        return (metadata.st_mode & 07777U) == 0700U;
    }
    return false;
}

[[nodiscard]] auto checked_directory_at(const int parent, const std::string_view name,
                                        const DirectorySecurity security, const uid_t expected_uid)
    -> Result<Descriptor> {
    const int raw = ::openat(parent, std::string{name}.c_str(),
                             O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    Descriptor directory{raw};
    struct stat metadata{};
    if (raw < 0 || ::fstat(raw, &metadata) != 0 ||
        !directory_metadata_is_valid(metadata, security, expected_uid)) {
        return std::unexpected{Error::denied};
    }
    return directory;
}

[[nodiscard]] auto ensure_private_directory(const int parent, const std::string_view name,
                                            const uid_t expected_uid) -> Result<Descriptor> {
    const int created = ::mkdirat(parent, std::string{name}.c_str(), 0700U);
    if (created != 0 && errno != EEXIST) {
        return std::unexpected{Error::unavailable};
    }
    if (created == 0) {
        const Descriptor fresh{::openat(parent, std::string{name}.c_str(),
                                        O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (fresh.get() < 0 ||
            ::syscall(SYS_fchmodat2, fresh.get(), "", 0700U, AT_EMPTY_PATH) != 0) {
            return std::unexpected{Error::unavailable};
        }
    }
    auto directory =
        checked_directory_at(parent, name, DirectorySecurity::private_child, expected_uid);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    if (!sync_descriptor(parent)) {
        return std::unexpected{Error::unavailable};
    }
    return directory;
}

[[nodiscard]] auto publication_root_at(const int root, const std::string_view plan_sha256,
                                       const uid_t expected_uid) -> Result<Descriptor> {
    const auto var =
        checked_directory_at(root, "var", DirectorySecurity::safe_ancestor, expected_uid);
    if (!var.has_value()) {
        return std::unexpected{var.error()};
    }
    const auto lib =
        checked_directory_at(var->get(), "lib", DirectorySecurity::safe_ancestor, expected_uid);
    if (!lib.has_value()) {
        return std::unexpected{lib.error()};
    }
    const auto service = checked_directory_at(
        lib->get(), "omarchy-privilege", DirectorySecurity::canonical_state_parent, expected_uid);
    if (!service.has_value()) {
        return std::unexpected{service.error()};
    }
    const auto upgrades = ensure_private_directory(service->get(), "upgrades", expected_uid);
    if (!upgrades.has_value()) {
        return std::unexpected{upgrades.error()};
    }
    const auto plan = ensure_private_directory(upgrades->get(), plan_sha256, expected_uid);
    if (!plan.has_value()) {
        return std::unexpected{plan.error()};
    }
    return ensure_private_directory(plan->get(), "native", expected_uid);
}

[[nodiscard]] auto publication_root(const std::string_view plan_sha256) -> Result<Descriptor> {
    const Descriptor root{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (root.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return publication_root_at(root.get(), plan_sha256, 0U);
}

#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
[[nodiscard]] auto test_publication_root(const std::filesystem::path &state_root,
                                         const std::string_view plan_sha256,
                                         const uid_t expected_uid) -> Result<Descriptor> {
    if (!state_root.is_absolute() || state_root.filename().empty() ||
        state_root.parent_path().empty()) {
        return std::unexpected{Error::denied};
    }
    const Descriptor root{
        ::open(state_root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (root.get() < 0) {
        return std::unexpected{Error::denied};
    }
    return publication_root_at(root.get(), plan_sha256, expected_uid);
}
#endif

[[nodiscard]] auto read_private_file(const int parent, const std::string_view name,
                                     const std::size_t maximum_bytes, const uid_t expected_uid)
    -> Result<std::string> {
    const Descriptor file{::openat(parent, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != expected_uid || metadata.st_nlink != 1U ||
        (metadata.st_mode & 07777U) != 0600U || metadata.st_size < 0 ||
        std::cmp_greater(metadata.st_size, maximum_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    if (!sync_descriptor(file.get())) {
        return std::unexpected{Error::unavailable};
    }
    return contents;
}

[[nodiscard]] auto write_all(const int file, const std::string_view bytes) -> bool {
    std::size_t offset{};
    while (offset < bytes.size()) {
        const ssize_t count = ::write(file, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto write_immutable(const int directory, const std::string_view name,
                                   const std::string_view bytes, const uid_t expected_uid)
    -> Result<void> {
    const int raw = ::openat(directory, std::string{name}.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
    if (raw < 0) {
        if (errno != EEXIST) {
            return std::unexpected{Error::unavailable};
        }
        const auto existing = read_private_file(directory, name, bytes.size(), expected_uid);
        if (!existing.has_value()) {
            return std::unexpected{existing.error()};
        }
        if (*existing != bytes) {
            return std::unexpected{Error::denied};
        }
        return sync_descriptor(directory) ? Result<void>{}
                                          : Result<void>{std::unexpected{Error::unavailable}};
    }
    const Descriptor file{raw};
    if (::fchmod(file.get(), 0600U) != 0 || !write_all(file.get(), bytes) ||
        !sync_descriptor(file.get()) || !sync_descriptor(directory)) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

[[nodiscard]] auto temporary_current_name(const std::string_view slot) -> Result<std::string> {
    std::array<std::uint8_t, 16U> random{};
    if (::getrandom(random.data(), random.size(), 0U) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string name{"." + std::string{slot} + ".tmp-"};
    name.reserve(name.size() + random.size() * 2U);
    for (const std::uint8_t value : random) {
        name.push_back(digits[value >> 4U]);
        name.push_back(digits[value & 0x0fU]);
    }
    return name;
}

[[nodiscard]] auto write_current(const int directory, const std::string_view slot,
                                 const std::string_view bytes) -> Result<void> {
    std::string temporary;
    int raw{-1};
    for (std::size_t attempt{}; attempt < maximum_temporary_name_attempts; ++attempt) {
        const auto candidate = temporary_current_name(slot);
        if (!candidate.has_value()) {
            return std::unexpected{candidate.error()};
        }
        temporary = *candidate;
        raw = ::openat(directory, temporary.c_str(),
                       O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
        if (raw >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return std::unexpected{Error::unavailable};
        }
    }
    if (raw < 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor file{raw};
    if (::fchmod(file.get(), 0600U) != 0 || !write_all(file.get(), bytes) ||
        !sync_descriptor(file.get())) {
        (void)::unlinkat(directory, temporary.c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    if (::syscall(SYS_renameat, directory, temporary.c_str(), directory,
                  std::string{slot}.c_str()) != 0) {
        (void)::unlinkat(directory, temporary.c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    return sync_descriptor(directory) ? Result<void>{}
                                      : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto publication_shape_is_valid(const std::string_view plan_sha256,
                                              const GuardOperation operation,
                                              const std::uint64_t after_epoch,
                                              const std::string_view evidence,
                                              const std::string_view receipt) -> bool {
    const auto decoded = parse_guard_receipt(receipt);
    return lower_hex(plan_sha256) && !operation_name(operation).empty() &&
           evidence.size() <= maximum_evidence_bytes &&
           receipt.size() <= maximum_upgrade_record_bytes && decoded.has_value() &&
           decoded->plan_sha256 == plan_sha256 && decoded->operation == operation &&
           decoded->after_epoch == after_epoch &&
           decoded->evidence_sha256 == sha256_hex(evidence) &&
           (operation != GuardOperation::advance || after_epoch != 0U);
}

[[nodiscard]] auto publish_from_root(const Descriptor &root, const uid_t expected_uid,
                                     const GuardOperation operation,
                                     const std::uint64_t after_epoch,
                                     const std::string_view evidence,
                                     const std::string_view receipt) -> Result<std::string> {
    const auto evidence_directory = ensure_private_directory(root.get(), "evidence", expected_uid);
    const auto receipt_directory = ensure_private_directory(root.get(), "receipts", expected_uid);
    const auto current_directory = ensure_private_directory(root.get(), "current", expected_uid);
    if (!evidence_directory.has_value() || !receipt_directory.has_value() ||
        !current_directory.has_value()) {
        return std::unexpected{Error::denied};
    }
    const std::string evidence_hash = sha256_hex(evidence);
    const std::string receipt_hash = sha256_hex(receipt);
    const auto evidence_written = write_immutable(
        evidence_directory->get(), evidence_hash + ".evidence", evidence, expected_uid);
    const auto receipt_written =
        evidence_written.has_value()
            ? write_immutable(receipt_directory->get(), receipt_hash + ".receipt", receipt,
                              expected_uid)
            : Result<void>{std::unexpected{evidence_written.error()}};
    const std::string slot = operation == GuardOperation::advance
                                 ? "advance-" + std::to_string(after_epoch)
                                 : std::string{operation_name(operation)};
    const auto current_written =
        receipt_written.has_value()
            ? write_current(current_directory->get(), slot, "receipt_sha256=" + receipt_hash + "\n")
            : Result<void>{std::unexpected{receipt_written.error()}};
    return current_written.has_value()
               ? Result<std::string>{receipt_hash}
               : Result<std::string>{std::unexpected{current_written.error()}};
}

} // namespace

auto publish_upgrade_receipt(const std::string &plan_sha256, const GuardOperation operation,
                             const std::uint64_t after_epoch, const std::string_view evidence,
                             const std::string_view receipt) -> Result<std::string> {
    if (::geteuid() != 0U ||
        !publication_shape_is_valid(plan_sha256, operation, after_epoch, evidence, receipt)) {
        return std::unexpected{Error::denied};
    }
    const auto root = publication_root(plan_sha256);
    if (!root.has_value()) {
        return std::unexpected{root.error()};
    }
    return publish_from_root(*root, 0U, operation, after_epoch, evidence, receipt);
}

#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
auto UpgradePublicationTestAccess::publish(UpgradePublicationTestBackend &backend,
                                           const std::string &plan_sha256,
                                           const GuardOperation operation,
                                           const std::uint64_t after_epoch,
                                           const std::string_view evidence,
                                           const std::string_view receipt) -> Result<std::string> {
    if (!backend.parents_safe ||
        !publication_shape_is_valid(plan_sha256, operation, after_epoch, evidence, receipt)) {
        return std::unexpected{Error::denied};
    }
    backend.parent_fsyncs += 3U;
    if (!backend.parent_fsync_succeeds) {
        return std::unexpected{Error::unavailable};
    }
    ++backend.evidence_before_receipt;
    if (!backend.evidence_reused_exact) {
        return std::unexpected{Error::denied};
    }
    ++backend.receipt_before_current;
    if (!backend.receipt_reused_exact || backend.fail_current) {
        return std::unexpected{Error::denied};
    }
    ++backend.current_fsyncs;
    return sha256_hex(receipt);
}

auto UpgradePublicationTestAccess::publish_at(const Paths &paths, const std::string &plan_sha256,
                                              const GuardOperation operation,
                                              const std::uint64_t after_epoch,
                                              const std::string_view evidence,
                                              const std::string_view receipt)
    -> Result<std::string> {
    const TestFaultScope fault_scope{paths.faults};
    if (!publication_shape_is_valid(plan_sha256, operation, after_epoch, evidence, receipt)) {
        return std::unexpected{Error::denied};
    }
    const auto root = test_publication_root(paths.state_root, plan_sha256, paths.expected_uid);
    return root.has_value() ? publish_from_root(*root, paths.expected_uid, operation, after_epoch,
                                                evidence, receipt)
                            : Result<std::string>{std::unexpected{root.error()}};
}
#endif

} // namespace omarchy::privilege
