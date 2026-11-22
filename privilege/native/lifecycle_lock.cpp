#include "lifecycle_lock.hpp"
#include "types.hpp"

#include <cerrno>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iterator>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::string_view lock_directory{"/run/omarchy-privilege"};
constexpr std::string_view lock_name{"authentication.lock"};
constexpr char state_name[]{"omarchy-privilege"};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

[[nodiscard]] auto directory_metadata_is_safe(const struct stat &metadata,
                                              const uid_t expected_owner,
                                              const bool is_lock_directory) -> bool {
    return S_ISDIR(metadata.st_mode) && metadata.st_uid == expected_owner &&
           (is_lock_directory ? (metadata.st_mode & 0777U) == 0700U
                              : (metadata.st_mode & 0022U) == 0U);
}

[[nodiscard]] auto root_owned_lock_directory(Descriptor current,
                                             const std::filesystem::path &relative_path,
                                             const uid_t expected_owner, const bool private_leaf)
    -> Result<Descriptor> {
    struct stat metadata{};
    if (::fstat(current.get(), &metadata) != 0 ||
        !directory_metadata_is_safe(metadata, expected_owner, false)) {
        return std::unexpected{Error::denied};
    }
    for (auto component = relative_path.begin(); component != relative_path.end(); ++component) {
        Descriptor next{::openat(current.get(), component->c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        const bool is_lock_directory = private_leaf && std::next(component) == relative_path.end();
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 ||
            !directory_metadata_is_safe(metadata, expected_owner, is_lock_directory)) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    return current;
}

[[nodiscard]] auto root_owned_lock_directory() -> Result<Descriptor> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    Descriptor root{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (root.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return root_owned_lock_directory(
        std::move(root), std::filesystem::path{std::string{lock_directory}}.relative_path(), 0,
        true);
}

// Every existing journal entry blocks ordinary lifecycle operations, even if its bytes or
// metadata are unreadable. The authenticated recovery path will validate the actual record.
[[nodiscard]] auto no_pending_recovery(const int state_parent, const uid_t owner) -> Result<void> {
    struct stat metadata{};
    if (::fstatat(state_parent, state_name, &metadata, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
    }
    if (!directory_metadata_is_safe(metadata, owner, false)) {
        return std::unexpected{Error::denied};
    }
    const Descriptor state{
        ::openat(state_parent, state_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (state.get() < 0 || ::fstat(state.get(), &metadata) != 0 ||
        !directory_metadata_is_safe(metadata, owner, false)) {
        return std::unexpected{Error::denied};
    }
    return ::fstatat(state.get(), interrupted_recovery_name, &metadata, AT_SYMLINK_NOFOLLOW) != 0 &&
                   errno == ENOENT
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto no_pending_recovery() -> Result<void> {
    Descriptor root{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const auto parent = root_owned_lock_directory(std::move(root), "var/lib", 0U, false);
    return parent.has_value() ? no_pending_recovery(parent->get(), 0U)
                              : Result<void>{std::unexpected{parent.error()}};
}

[[nodiscard]] auto lock_lifecycle_file(const int operation) -> Result<Descriptor> {
    const auto directory = root_owned_lock_directory();
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    Descriptor lock{::openat(directory->get(), std::string{lock_name}.c_str(),
                             O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (lock.get() < 0 || ::fstat(lock.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_nlink != 1 || (metadata.st_mode & 0777U) != 0600U) {
        return std::unexpected{Error::denied};
    }
    while (::flock(lock.get(), operation) != 0) {
        if (errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
    return lock;
}

} // namespace

LifecycleReadLock::LifecycleReadLock(const int descriptor) noexcept : descriptor_{descriptor} {}

LifecycleReadLock::LifecycleReadLock(LifecycleReadLock &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

LifecycleReadLock::~LifecycleReadLock() {
    if (descriptor_ >= 0) {
        static_cast<void>(::close(descriptor_));
    }
}

auto LifecycleReadLock::valid() const noexcept -> bool { return descriptor_ >= 0; }

auto try_acquire_lifecycle_read_lock() -> Result<LifecycleReadLock> {
    auto lock = lock_lifecycle_file(LOCK_SH | LOCK_NB);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto recovery = no_pending_recovery();
    if (!recovery.has_value()) {
        return std::unexpected{recovery.error()};
    }
    return LifecycleReadLock{lock->release()};
}

LifecycleWriteLock::LifecycleWriteLock(const int descriptor) noexcept : descriptor_{descriptor} {}

LifecycleWriteLock::LifecycleWriteLock(LifecycleWriteLock &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

auto LifecycleWriteLock::operator=(LifecycleWriteLock &&other) noexcept -> LifecycleWriteLock & {
    if (this != &other) {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
}

LifecycleWriteLock::~LifecycleWriteLock() {
    if (descriptor_ >= 0) {
        static_cast<void>(::close(descriptor_));
    }
}

auto LifecycleWriteLock::valid() const noexcept -> bool { return descriptor_ >= 0; }

auto acquire_lifecycle_write_lock() -> Result<LifecycleWriteLock> {
    auto lock = lock_lifecycle_file(LOCK_EX);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto recovery = no_pending_recovery();
    if (!recovery.has_value()) {
        return std::unexpected{recovery.error()};
    }
    return LifecycleWriteLock{lock->release()};
}

auto LifecycleWriteLock::acquire_for_interrupted_recovery() -> Result<LifecycleWriteLock> {
    auto lock = lock_lifecycle_file(LOCK_EX | LOCK_NB);
    return lock.has_value() ? Result<LifecycleWriteLock>{LifecycleWriteLock{lock->release()}}
                            : Result<LifecycleWriteLock>{std::unexpected{lock.error()}};
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_LOCK_TEST_HARNESS
auto LifecycleLockTestAccess::directory_is_safe_for_test(const std::filesystem::path &root,
                                                         const std::filesystem::path &relative)
    -> bool {
    if (relative.empty() || relative.is_absolute()) {
        return false;
    }
    Descriptor root_descriptor{
        ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (root_descriptor.get() < 0) {
        return false;
    }
    return root_owned_lock_directory(std::move(root_descriptor), relative, ::geteuid(), true)
        .has_value();
}
auto LifecycleLockTestAccess::no_pending_recovery_for_test(const std::filesystem::path &parent)
    -> Result<void> {
    const Descriptor descriptor{
        ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (descriptor.get() < 0) {
        return std::unexpected{Error::denied};
    }
    return no_pending_recovery(descriptor.get(), ::geteuid());
}
#endif

} // namespace omarchy::privilege
