#include "broker_server.hpp"

#include "broker.hpp"
#include "broker_wire.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <expected>
#include <filesystem>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace omarchy::privilege {
namespace {

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto valid() const noexcept -> bool { return descriptor_ >= 0; }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

class BoundSocketPath final {
  public:
    BoundSocketPath(std::filesystem::path path, const struct stat &metadata)
        : path_{std::move(path)}, device_{metadata.st_dev}, inode_{metadata.st_ino} {}
    BoundSocketPath(const BoundSocketPath &) = delete;
    auto operator=(const BoundSocketPath &) -> BoundSocketPath & = delete;
    BoundSocketPath(BoundSocketPath &&other) noexcept
        : path_{std::move(other.path_)}, device_{other.device_}, inode_{other.inode_},
          active_{std::exchange(other.active_, false)} {}
    auto operator=(BoundSocketPath &&other) noexcept -> BoundSocketPath & {
        if (this != &other) {
            cleanup();
            path_ = std::move(other.path_);
            device_ = other.device_;
            inode_ = other.inode_;
            active_ = std::exchange(other.active_, false);
        }
        return *this;
    }
    ~BoundSocketPath() { cleanup(); }

    [[nodiscard]] auto matches(const struct stat &metadata) const noexcept -> bool {
        return S_ISSOCK(metadata.st_mode) && metadata.st_dev == device_ &&
               metadata.st_ino == inode_;
    }

  private:
    auto cleanup() noexcept -> void {
        if (!active_) {
            return;
        }
        struct stat current{};
        if (::lstat(path_.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
            current.st_dev == device_ && current.st_ino == inode_) {
            (void)::unlink(path_.c_str());
        }
        active_ = false;
    }

    std::filesystem::path path_;
    dev_t device_{};
    ino_t inode_{};
    bool active_{true};
};

[[nodiscard]] auto safe_endpoint(const BrokerSocketEndpoint &endpoint) -> bool {
    const auto parent = endpoint.path.parent_path();
    const auto name = endpoint.path.filename();
    if (!endpoint.path.is_absolute() || parent.empty() || name.empty() || name == "." ||
        name == ".." || endpoint.mode != 0660U ||
        endpoint.path.string().size() >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    struct stat directory{};
    return ::lstat(parent.c_str(), &directory) == 0 && S_ISDIR(directory.st_mode) &&
           directory.st_uid == endpoint.owner && (directory.st_mode & 0022U) == 0U;
}

[[nodiscard]] auto socket_address(const std::filesystem::path &path) -> sockaddr_un {
    sockaddr_un result{};
    result.sun_family = AF_UNIX;
    const std::string text = path.string();
    // INVARIANT: text fits sun_path and sockaddr_un is zero initialized.
    std::memcpy(result.sun_path, text.data(), text.size());
    return result;
}

[[nodiscard]] auto status_response(const Request &request) -> Result<Bytes> {
    if (request.operation != BrokerOperation::status) {
        return std::unexpected{Error::unsupported_operation};
    }
    const auto *const status = std::get_if<StatusRequest>(&request.payload);
    if (status == nullptr) {
        return std::unexpected{Error::invalid_input};
    }
    return encode_broker_status_response(
        {.request_id = status->request_id, .outcome = ExecutionOutcome{Unknown{}}});
}

} // namespace

struct BrokerStatusServer::Impl final {
    Impl(Descriptor source_listener, BoundSocketPath source_socket)
        : socket{std::move(source_socket)}, listener{std::move(source_listener)} {}

    BoundSocketPath socket;
    Descriptor listener;
    Descriptor client;
};

BrokerStatusServer::BrokerStatusServer(std::unique_ptr<Impl> impl) : impl_{std::move(impl)} {}

BrokerStatusServer::~BrokerStatusServer() = default;

auto BrokerStatusServer::create(const BrokerSocketEndpoint &endpoint)
    -> Result<std::unique_ptr<BrokerStatusServer>> {
    if (!safe_endpoint(endpoint)) {
        return std::unexpected{Error::denied};
    }
    struct stat existing{};
    if (::lstat(endpoint.path.c_str(), &existing) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    Descriptor listener{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0)};
    if (!listener.valid()) {
        return std::unexpected{Error::unavailable};
    }
    const sockaddr_un address = socket_address(endpoint.path);
    if (::bind(listener.get(),
               // INVARIANT: sockaddr_un begins with sa_family_t and address is fully initialized.
               reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat bound{};
    if (::lstat(endpoint.path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode)) {
        return std::unexpected{Error::unavailable};
    }
    BoundSocketPath socket_path{endpoint.path, bound};
    if (::chown(endpoint.path.c_str(), endpoint.owner, endpoint.group) != 0 ||
        ::chmod(endpoint.path.c_str(), endpoint.mode) != 0 ||
        ::lstat(endpoint.path.c_str(), &bound) != 0 || !socket_path.matches(bound) ||
        bound.st_uid != endpoint.owner || bound.st_gid != endpoint.group ||
        (bound.st_mode & 0777U) != endpoint.mode || ::listen(listener.get(), 16) != 0) {
        return std::unexpected{Error::denied};
    }
    auto impl = std::make_unique<Impl>(std::move(listener), std::move(socket_path));
    return std::make_unique<BrokerStatusServer>(std::move(impl));
}

auto BrokerStatusServer::accept_client() -> Result<void> {
    if (impl_->client.valid()) {
        return std::unexpected{Error::denied};
    }
    const int accepted =
        ::accept4(impl_->listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (accepted < 0) {
        return std::unexpected{errno == EINTR ? Error::unavailable : Error::denied};
    }
    Descriptor candidate{accepted};
    if (!KernelPeer::enable_capture(candidate.get()).has_value()) {
        return std::unexpected{Error::unavailable};
    }
    impl_->client = std::move(candidate);
    return {};
}

auto BrokerStatusServer::serve_request() -> Result<void> {
    if (!impl_->client.valid()) {
        return std::unexpected{Error::denied};
    }
    std::array<std::byte, Limits::maximum_frame_bytes> frame{};
    auto received = KernelPeer::receive(impl_->client.get(), frame);
    if (!received.has_value()) {
        impl_->client.reset();
        return std::unexpected{received.error()};
    }
    auto [peer, length] = std::move(*received);
    const BrokerPacketMetadata metadata{
        .received_file_descriptors = peer.transferred_descriptor_count(),
        .packet_truncated = false,
        .control_truncated = false,
    };
    auto request = decode_broker_request(ByteView{frame.data(), length}, metadata);
    if (!request.has_value()) {
        impl_->client.reset();
        return std::unexpected{request.error()};
    }
    auto response = status_response(*request);
    if (!response.has_value() ||
        ::send(impl_->client.get(), response->data(), response->size(),
               MSG_NOSIGNAL | MSG_DONTWAIT) != static_cast<ssize_t>(response->size())) {
        impl_->client.reset();
        return std::unexpected{response.has_value() ? Error::unavailable : response.error()};
    }
    return {};
}

auto BrokerStatusServer::has_client() const noexcept -> bool { return impl_->client.valid(); }

} // namespace omarchy::privilege
