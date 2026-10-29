#include "queued_command.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <asm-generic/socket.h>
#include <expected>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <utility>

namespace omarchy::privilege {
OutputWriterPair::OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer) noexcept
    : stdout_{std::move(stdout_writer)}, stderr_{std::move(stderr_writer)} {}

OutputWriterPair::OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer,
                                   const Identity stdout_identity,
                                   const Identity stderr_identity) noexcept
    : stdout_{std::move(stdout_writer)}, stderr_{std::move(stderr_writer)},
      stdout_identity_{stdout_identity}, stderr_identity_{stderr_identity} {}

auto OutputWriterPair::capture(OutputWriterPair writers) -> Result<OutputWriterPair> {
    if (writers.stdout_.get() == writers.stderr_.get()) {
        return std::unexpected{Error::denied};
    }
    const auto stdout_identity = writable_identity(writers.stdout_.get());
    const auto stderr_identity = writable_identity(writers.stderr_.get());
    if (!stdout_identity || !stderr_identity) {
        return std::unexpected{Error::denied};
    }
    return OutputWriterPair{std::move(writers.stdout_), std::move(writers.stderr_),
                            *stdout_identity, *stderr_identity};
}

auto OutputWriterPair::verify_live() const -> Result<void> {
    if (stdout_.get() == stderr_.get()) {
        return std::unexpected{Error::denied};
    }
    const auto stdout_identity = writable_identity(stdout_.get());
    const auto stderr_identity = writable_identity(stderr_.get());
    if (!stdout_identity || !stderr_identity ||
        stdout_identity->device != stdout_identity_.device ||
        stdout_identity->inode != stdout_identity_.inode ||
        stderr_identity->device != stderr_identity_.device ||
        stderr_identity->inode != stderr_identity_.inode) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto OutputWriterPair::writable_identity(const int descriptor) -> Result<Identity> {
    struct stat metadata{};
    if (descriptor < 0 || ::fstat(descriptor, &metadata) != 0) {
        return std::unexpected{Error::invalid_input};
    }
    const int raw_flags = ::fcntl(descriptor, F_GETFL);
    if (raw_flags < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto flags = static_cast<unsigned int>(raw_flags);
    const unsigned int access = flags & static_cast<unsigned int>(O_ACCMODE);
    if (access != static_cast<unsigned int>(O_WRONLY) &&
        access != static_cast<unsigned int>(O_RDWR)) {
        return std::unexpected{Error::denied};
    }
    if (S_ISREG(metadata.st_mode) || S_ISFIFO(metadata.st_mode) || S_ISCHR(metadata.st_mode)) {
        return Identity{
            .device = metadata.st_dev,
            .inode = metadata.st_ino,
        };
    }
    if (!S_ISSOCK(metadata.st_mode)) {
        return std::unexpected{Error::denied};
    }
    int socket_type{};
    socklen_t socket_type_size = sizeof(socket_type);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &socket_type, &socket_type_size) != 0 ||
        socket_type_size != sizeof(socket_type) || socket_type != SOCK_STREAM) {
        return std::unexpected{Error::denied};
    }
    sockaddr_storage peer{};
    socklen_t peer_size = sizeof(peer);
    // INVARIANT: sockaddr_storage is zero-initialized and has sockaddr-compatible alignment.
    if (::getpeername(descriptor, reinterpret_cast<sockaddr *>(&peer), &peer_size) != 0) {
        return std::unexpected{Error::denied};
    }
    return Identity{
        .device = metadata.st_dev,
        .inode = metadata.st_ino,
    };
}
} // namespace omarchy::privilege
