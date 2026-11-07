#include "stale_socket_retirement.hpp"
#include "types.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto valid_socket(const struct stat &metadata, const uid_t owner) -> bool {
    return S_ISSOCK(metadata.st_mode) && metadata.st_uid == owner &&
           (metadata.st_mode & 0777U) == 0660U && metadata.st_dev != 0U && metadata.st_ino != 0U;
}

auto close_descriptor(int &descriptor) noexcept -> void {
    if (descriptor >= 0) {
        static_cast<void>(::close(descriptor));
        descriptor = -1;
    }
}

[[nodiscard]] auto socket_refuses_peer(const std::string_view path) -> bool {
    if (path.empty() || path.size() >= sizeof(sockaddr_un{}.sun_path) || path.contains('\0')) {
        return false;
    }
    const int socket = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (socket < 0) {
        return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    // INVARIANT: checked path length fits sun_path and address is zero initialized.
    std::memcpy(address.sun_path, path.data(), path.size());
    const bool refused =
        ::connect(socket,
                  // INVARIANT: sockaddr_un begins with sa_family_t and address is initialized.
                  reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 &&
        errno == ECONNREFUSED;
    static_cast<void>(::close(socket));
    return refused;
}

} // namespace

PinnedStaleSocket::PinnedStaleSocket(const int directory, const int endpoint, std::string name,
                                     std::string path, const std::uint64_t device,
                                     const std::uint64_t inode, const uid_t owner) noexcept
    : directory_{directory}, endpoint_{endpoint}, name_{std::move(name)}, path_{std::move(path)},
      device_{device}, inode_{inode}, owner_{owner} {}

PinnedStaleSocket::PinnedStaleSocket(PinnedStaleSocket &&other) noexcept
    : directory_{std::exchange(other.directory_, -1)},
      endpoint_{std::exchange(other.endpoint_, -1)}, name_{std::move(other.name_)},
      path_{std::move(other.path_)}, device_{other.device_}, inode_{other.inode_},
      owner_{other.owner_} {}

auto PinnedStaleSocket::operator=(PinnedStaleSocket &&other) noexcept -> PinnedStaleSocket & {
    if (this != &other) {
        close_descriptor(directory_);
        close_descriptor(endpoint_);
        directory_ = std::exchange(other.directory_, -1);
        endpoint_ = std::exchange(other.endpoint_, -1);
        name_ = std::move(other.name_);
        path_ = std::move(other.path_);
        device_ = other.device_;
        inode_ = other.inode_;
        owner_ = other.owner_;
    }
    return *this;
}

PinnedStaleSocket::~PinnedStaleSocket() {
    close_descriptor(directory_);
    close_descriptor(endpoint_);
}

auto PinnedStaleSocket::pin(const std::string_view path) -> Result<PinnedStaleSocket> {
    return pin_for_owner(path, 0U);
}

auto PinnedStaleSocket::pin_for_owner(const std::string_view path, const uid_t owner)
    -> Result<PinnedStaleSocket> {
    if (path.empty() || path.front() != '/' || path.contains('\0')) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string stable_path{path};
    const std::size_t slash = stable_path.rfind('/');
    if (slash == 0U || slash == std::string::npos || slash + 1U == stable_path.size()) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string directory_path = stable_path.substr(0U, slash);
    const std::string name = stable_path.substr(slash + 1U);
    const int directory =
        ::open(directory_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat parent{};
    const int endpoint =
        directory < 0 ? -1 : ::openat(directory, name.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
    struct stat retained{};
    struct stat named{};
    if (directory < 0 || endpoint < 0 || ::fstat(directory, &parent) != 0 ||
        !S_ISDIR(parent.st_mode) || parent.st_uid != owner || (parent.st_mode & 0022U) != 0U ||
        ::fstat(endpoint, &retained) != 0 ||
        ::fstatat(directory, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !valid_socket(retained, owner) || !valid_socket(named, owner) ||
        retained.st_dev != named.st_dev || retained.st_ino != named.st_ino) {
        if (endpoint >= 0) {
            static_cast<void>(::close(endpoint));
        }
        if (directory >= 0) {
            static_cast<void>(::close(directory));
        }
        return std::unexpected{Error::denied};
    }
    return PinnedStaleSocket{directory,
                             endpoint,
                             name,
                             stable_path,
                             static_cast<std::uint64_t>(retained.st_dev),
                             static_cast<std::uint64_t>(retained.st_ino),
                             owner};
}

auto PinnedStaleSocket::matches_named_endpoint() const -> bool {
    struct stat retained{};
    if (::fstat(endpoint_, &retained) != 0 || !valid_socket(retained, owner_) ||
        static_cast<std::uint64_t>(retained.st_dev) != device_ ||
        static_cast<std::uint64_t>(retained.st_ino) != inode_) {
        return false;
    }
    struct stat named{};
    return ::fstatat(directory_, name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           valid_socket(named, owner_) && static_cast<std::uint64_t>(named.st_dev) == device_ &&
           static_cast<std::uint64_t>(named.st_ino) == inode_;
}

auto PinnedStaleSocket::remove_if_stale() const -> Result<void> {
    struct stat retained{};
    if (::fstat(endpoint_, &retained) != 0 || !valid_socket(retained, owner_) ||
        static_cast<std::uint64_t>(retained.st_dev) != device_ ||
        static_cast<std::uint64_t>(retained.st_ino) != inode_) {
        return std::unexpected{Error::denied};
    }
    struct stat named{};
    if (::fstatat(directory_, name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
    }
    if (!valid_socket(named, owner_) || static_cast<std::uint64_t>(named.st_dev) != device_ ||
        static_cast<std::uint64_t>(named.st_ino) != inode_ || !socket_refuses_peer(path_) ||
        ::fstatat(directory_, name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !valid_socket(named, owner_) || static_cast<std::uint64_t>(named.st_dev) != device_ ||
        static_cast<std::uint64_t>(named.st_ino) != inode_ ||
        ::unlinkat(directory_, name_.c_str(), 0) != 0 || ::fsync(directory_) != 0 ||
        ::fstatat(directory_, name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    return {};
}

#ifdef OMARCHY_PRIVILEGE_STALE_SOCKET_RETIREMENT_TEST_HARNESS
auto test::PinnedStaleSocketTestAccess::pin(const std::string_view path, const uid_t owner)
    -> Result<PinnedStaleSocket> {
    return PinnedStaleSocket::pin_for_owner(path, owner);
}
#endif

} // namespace omarchy::privilege
