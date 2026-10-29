#include "lifecycle_lock.hpp"
#include "types.hpp"

#include <cerrno>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::string_view lock_directory{"/run/omarchy-privilege"};
constexpr std::string_view lock_name{"authentication.lock"};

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

[[nodiscard]] auto root_owned_lock_directory() -> Result<Descriptor> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path path{std::string{lock_directory}};
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const std::filesystem::path &component : path.relative_path()) {
        Descriptor next{::openat(current.get(), component.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 || (metadata.st_mode & 0777U) != 0700U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    return current;
}

} // namespace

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
    while (::flock(lock.get(), LOCK_EX) != 0) {
        if (errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
    return LifecycleWriteLock{lock.release()};
}

} // namespace omarchy::privilege
