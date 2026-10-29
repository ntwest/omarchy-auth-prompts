#pragma once

#include "types.hpp"

namespace omarchy::privilege {

// Owns the fixed root lifecycle lock. A caller holding this lock may subsequently acquire a
// narrower durable-record lock, but durable record code never acquires this lock in reverse.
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

    int descriptor_{-1};

    friend auto acquire_lifecycle_write_lock() -> Result<LifecycleWriteLock>;
};

[[nodiscard]] auto acquire_lifecycle_write_lock() -> Result<LifecycleWriteLock>;

} // namespace omarchy::privilege
