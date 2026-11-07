#include "stale_socket_retirement.hpp"

#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return value_; }

  private:
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
            value_ = -1;
        }
    }

    int value_;
};

class TemporaryDirectory final {
  public:
    TemporaryDirectory() {
        const auto base = std::filesystem::temp_directory_path();
        for (unsigned int attempt{}; attempt != 64U; ++attempt) {
            std::error_code error;
            const auto candidate = base / ("omarchy-legacy-socket." + std::to_string(::getpid()) +
                                           "." + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate, error)) {
                path_ = candidate.string();
                return;
            }
        }
    }
    TemporaryDirectory(const TemporaryDirectory &) = delete;
    auto operator=(const TemporaryDirectory &) -> TemporaryDirectory & = delete;
    ~TemporaryDirectory() {
        if (!path_.empty()) {
            static_cast<void>(::unlink((path_ + "/broker.sock").c_str()));
            static_cast<void>(::rmdir(path_.c_str()));
        }
    }
    [[nodiscard]] auto path() const -> const std::string & { return path_; }

  private:
    std::string path_;
};

[[nodiscard]] auto bind_listener(const std::string_view path) -> Descriptor {
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    if (listener.get() < 0 || path.empty() || path.size() >= sizeof(sockaddr_un{}.sun_path)) {
        return Descriptor{};
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    // INVARIANT: checked path length fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, path.data(), path.size());
    if (::bind(listener.get(),
               // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
               reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 ||
        ::chmod(std::string{path}.c_str(), 0660U) != 0 || ::listen(listener.get(), 1) != 0) {
        return Descriptor{};
    }
    return listener;
}

[[nodiscard]] auto endpoint_exists(const std::string_view path) -> bool {
    struct stat metadata{};
    return ::lstat(std::string{path}.c_str(), &metadata) == 0 && S_ISSOCK(metadata.st_mode);
}

[[nodiscard]] auto stale_socket_is_removed() -> bool {
    const TemporaryDirectory directory;
    const std::string path = directory.path() + "/broker.sock";
    {
        const Descriptor listener = bind_listener(path);
        if (directory.path().empty() || listener.get() < 0) {
            return false;
        }
    }
    auto pinned = test::PinnedStaleSocketTestAccess::pin(path, ::getuid());
    return pinned.has_value() && pinned->remove_if_stale().has_value() && !endpoint_exists(path);
}

[[nodiscard]] auto live_socket_is_not_removed() -> bool {
    const TemporaryDirectory directory;
    const std::string path = directory.path() + "/broker.sock";
    const Descriptor listener = bind_listener(path);
    auto pinned = test::PinnedStaleSocketTestAccess::pin(path, ::getuid());
    return !directory.path().empty() && listener.get() >= 0 && pinned.has_value() &&
           !pinned->remove_if_stale().has_value() && endpoint_exists(path);
}

[[nodiscard]] auto replacement_socket_is_not_removed() -> bool {
    const TemporaryDirectory directory;
    const std::string path = directory.path() + "/broker.sock";
    {
        const Descriptor listener = bind_listener(path);
        if (directory.path().empty() || listener.get() < 0) {
            return false;
        }
    }
    auto pinned = test::PinnedStaleSocketTestAccess::pin(path, ::getuid());
    if (!pinned.has_value() || ::unlink(path.c_str()) != 0) {
        return false;
    }
    const Descriptor replacement = bind_listener(path);
    return replacement.get() >= 0 && !pinned->remove_if_stale().has_value() &&
           endpoint_exists(path);
}

[[nodiscard]] auto graceful_unlink_is_accepted_after_pinning() -> bool {
    const TemporaryDirectory directory;
    const std::string path = directory.path() + "/broker.sock";
    {
        const Descriptor listener = bind_listener(path);
        if (directory.path().empty() || listener.get() < 0) {
            return false;
        }
    }
    auto pinned = test::PinnedStaleSocketTestAccess::pin(path, ::getuid());
    return pinned.has_value() && ::unlink(path.c_str()) == 0 &&
           pinned->remove_if_stale().has_value() && !endpoint_exists(path);
}

} // namespace
} // namespace omarchy::privilege

int main() {
    using omarchy::privilege::graceful_unlink_is_accepted_after_pinning;
    using omarchy::privilege::live_socket_is_not_removed;
    using omarchy::privilege::replacement_socket_is_not_removed;
    using omarchy::privilege::stale_socket_is_removed;
    const bool stale = stale_socket_is_removed();
    const bool live = live_socket_is_not_removed();
    const bool replacement = replacement_socket_is_not_removed();
    const bool graceful = graceful_unlink_is_accepted_after_pinning();
    if (!stale || !live || !replacement || !graceful) {
        std::cerr << "stale=" << stale << " live=" << live << " replacement=" << replacement
                  << " graceful=" << graceful << '\n';
        return 1;
    }
    return 0;
}
