#pragma once

#include "types.hpp"

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_LOCK_TEST_HARNESS
#include <filesystem>
#endif

namespace omarchy::privilege {

inline constexpr char interrupted_recovery_name[]{"interrupted-authentication-recovery-v1"};

// Owns the fixed root lifecycle lock. A caller holding this lock may subsequently acquire a
// narrower durable-record lock, but durable record code never acquires this lock in reverse.
class PinnedClosingManagedAuthority;

class LifecycleReadLock final {
  public:
    LifecycleReadLock(const LifecycleReadLock &) = delete;
    auto operator=(const LifecycleReadLock &) -> LifecycleReadLock & = delete;
    LifecycleReadLock(LifecycleReadLock &&other) noexcept;
    auto operator=(LifecycleReadLock &&) -> LifecycleReadLock & = delete;
    ~LifecycleReadLock();

    [[nodiscard]] auto valid() const noexcept -> bool;

  private:
    explicit LifecycleReadLock(int descriptor) noexcept;
    int descriptor_{-1};
    friend auto try_acquire_lifecycle_read_lock() -> Result<LifecycleReadLock>;
};

// Active request checks may share the launcher's lease, but must refuse while a writer owns it.
[[nodiscard]] auto try_acquire_lifecycle_read_lock() -> Result<LifecycleReadLock>;

class LifecycleWriteLock final {
  public:
    LifecycleWriteLock(const LifecycleWriteLock &) = delete;
    auto operator=(const LifecycleWriteLock &) -> LifecycleWriteLock & = delete;
    LifecycleWriteLock(LifecycleWriteLock &&other) noexcept;
    auto operator=(LifecycleWriteLock &&other) noexcept -> LifecycleWriteLock &;
    ~LifecycleWriteLock();

    [[nodiscard]] auto valid() const noexcept -> bool;

  private:
    explicit LifecycleWriteLock(int descriptor) noexcept;

    [[nodiscard]] static auto acquire_for_interrupted_recovery() -> Result<LifecycleWriteLock>;

    int descriptor_{-1};

    friend auto recover_interrupted_authentication(const RequestId &id) -> Result<void>;
    friend auto retire_interrupted_recovery_services(const RequestId &id) -> Result<void>;
    friend auto archive_interrupted_authentication(const RequestId &id) -> Result<void>;
    friend auto publish_interrupted_authority_retirement(
        const RequestId &id, const PinnedClosingManagedAuthority &authority) -> Result<void>;
    friend auto reconcile_interrupted_authentication(const RequestId &id) -> Result<void>;
    friend auto acquire_lifecycle_write_lock() -> Result<LifecycleWriteLock>;
};

// Acquires the ordinary lifecycle lock only while there is no pending offline recovery.
[[nodiscard]] auto acquire_lifecycle_write_lock() -> Result<LifecycleWriteLock>;

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_LOCK_TEST_HARNESS
// This uninstalled seam validates fixture directory metadata only. It cannot acquire a lock or
// construct an authority capability from the fixture path.
class LifecycleLockTestAccess final {
  public:
    [[nodiscard]] static auto directory_is_safe_for_test(const std::filesystem::path &root,
                                                         const std::filesystem::path &relative)
        -> bool;
    [[nodiscard]] static auto no_pending_recovery_for_test(const std::filesystem::path &parent)
        -> Result<void>;
};
#endif

} // namespace omarchy::privilege
