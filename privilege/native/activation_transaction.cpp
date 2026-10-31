#include "activation_transaction.hpp"
#include "closed_status_client.hpp"
#include "current_policy_witness.hpp"
#include "lifecycle_lock.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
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

constexpr std::size_t maximum_record_bytes{4'096U};
constexpr std::string_view transaction_directory{"/var/lib/omarchy-privilege"};
constexpr std::string_view transaction_name{"activation-transaction-v1"};

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{other.release()} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int {
        const int result = descriptor_;
        descriptor_ = -1;
        return result;
    }
    auto reset(const int descriptor = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = descriptor;
    }

  private:
    int descriptor_;
};

[[nodiscard]] auto valid_state_parent(const struct stat &metadata, const uid_t expected_uid)
    -> bool {
    return S_ISDIR(metadata.st_mode) && metadata.st_uid == expected_uid &&
           (metadata.st_mode & 07777U) == 0755U;
}

[[nodiscard]] auto root_owned_transaction_directory() -> Result<Descriptor> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const std::filesystem::path path{transaction_directory};
    for (const std::filesystem::path &component : path.relative_path()) {
        Descriptor next{::openat(current.get(), component.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    struct stat metadata{};
    if (::fstat(current.get(), &metadata) != 0 || !valid_state_parent(metadata, 0U)) {
        return std::unexpected{Error::denied};
    }
    return current;
}

[[nodiscard]] auto random_temporary_name() -> Result<std::string> {
    std::array<std::uint8_t, 16U> random{};
    if (::getrandom(random.data(), random.size(), 0) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{".activation-"};
    result.reserve(result.size() + random.size() * 2U);
    for (const std::uint8_t value : random) {
        result.push_back(digits[value >> 4U]);
        result.push_back(digits[value & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto write_record(const int directory, const std::string_view name,
                                const std::string_view contents) -> Result<void> {
    const auto temporary = random_temporary_name();
    if (!temporary.has_value()) {
        return std::unexpected{temporary.error()};
    }
    Descriptor file{::openat(directory, temporary->c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::size_t position{};
    while (position < contents.size()) {
        const ssize_t count =
            ::write(file.get(), contents.data() + position, contents.size() - position);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            (void)::unlinkat(directory, temporary->c_str(), 0);
            return std::unexpected{Error::unavailable};
        }
        position += static_cast<std::size_t>(count);
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || metadata.st_nlink != 1 ||
        (metadata.st_mode & 0777U) != 0600U || ::fsync(file.get()) != 0) {
        (void)::unlinkat(directory, temporary->c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    file.reset();
    if (::syscall(SYS_renameat2, directory, temporary->c_str(), directory,
                  std::string{name}.c_str(), 0U) != 0) {
        (void)::unlinkat(directory, temporary->c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    return ::fsync(directory) == 0 ? Result<void>{}
                                   : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto read_record(const int directory, const std::string_view name, const uid_t owner)
    -> Result<std::string> {
    const Descriptor file{::openat(directory, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != owner || metadata.st_nlink != 1 || (metadata.st_mode & 0777U) != 0600U) {
        return std::unexpected{Error::denied};
    }
    std::string contents;
    contents.reserve(maximum_record_bytes);
    std::array<char, 1024U> buffer{};
    while (contents.size() <= maximum_record_bytes) {
        const ssize_t count = ::read(file.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        const auto size = static_cast<std::size_t>(count);
        if (size > maximum_record_bytes - contents.size()) {
            return std::unexpected{Error::denied};
        }
        contents.append(buffer.data(), size);
    }
    return contents;
}

[[nodiscard]] auto transaction_state(const std::string_view value)
    -> Result<ActivationTransactionState> {
    if (value == "pending") {
        return ActivationTransactionState::pending;
    }
    if (value == "acknowledged") {
        return ActivationTransactionState::acknowledged;
    }
    return std::unexpected{Error::invalid_input};
}

} // namespace

auto encode_activation_transaction(const ActivationTransaction &transaction)
    -> Result<std::string> {
    const auto witness = encode_current_policy_witness(transaction.witness);
    if (!witness.has_value()) {
        return std::unexpected{witness.error()};
    }
    const std::string_view state = transaction.state == ActivationTransactionState::pending
                                       ? std::string_view{"pending"}
                                       : std::string_view{"acknowledged"};
    std::string result{"version=1\nstate="};
    result += state;
    result += '\n';
    result += *witness;
    if (result.size() > maximum_record_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

auto parse_activation_transaction(const std::string_view contents)
    -> Result<ActivationTransaction> {
    constexpr std::string_view prefix{"version=1\nstate="};
    if (contents.size() <= prefix.size() || contents.size() > maximum_record_bytes ||
        !contents.starts_with(prefix)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t state_start = prefix.size();
    const std::size_t state_end = contents.find('\n', state_start);
    if (state_end == std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const auto state = transaction_state(contents.substr(state_start, state_end - state_start));
    const auto witness = parse_current_policy_witness(contents.substr(state_end + 1U));
    if (!state.has_value() || !witness.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    ActivationTransaction transaction{.state = *state, .witness = *witness};
    const auto canonical = encode_activation_transaction(transaction);
    if (!canonical.has_value() || *canonical != contents) {
        return std::unexpected{Error::invalid_input};
    }
    return transaction;
}

auto write_activation_transaction(const ActivationTransaction &transaction) -> Result<void> {
    const auto encoded = encode_activation_transaction(transaction);
    const auto directory = root_owned_transaction_directory();
    if (!encoded.has_value() || !directory.has_value()) {
        return std::unexpected{encoded.has_value() ? directory.error() : encoded.error()};
    }
    return write_record(directory->get(), transaction_name, *encoded);
}

auto read_activation_transaction() -> Result<ActivationTransaction> {
    const auto directory = root_owned_transaction_directory();
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto contents = read_record(directory->get(), transaction_name, 0U);
    return contents.has_value() ? parse_activation_transaction(*contents)
                                : Result<ActivationTransaction>{std::unexpected{contents.error()}};
}

auto begin_pending_activation_transaction() -> Result<ActivationTransaction> {
    const auto lock = acquire_lifecycle_write_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto published = read_published_current_policy_witness_with_lock(*lock);
    const auto captured = capture_current_policy_witness_with_lock(*lock);
    const auto refreshed = captured.has_value()
                               ? capture_current_policy_witness_with_lock(*lock)
                               : Result<CurrentPolicyWitness>{std::unexpected{captured.error()}};
    if (!published.has_value() || !captured.has_value() || !refreshed.has_value() ||
        !current_policy_witnesses_match(*published, *captured) ||
        !current_policy_witnesses_match(*captured, *refreshed)) {
        return std::unexpected{Error::denied};
    }
    const auto closed = prove_fixed_closed_broker_for_activation();
    if (!closed.has_value()) {
        return std::unexpected{closed.error()};
    }
    const ActivationTransaction transaction{
        .state = ActivationTransactionState::pending,
        .witness = *refreshed,
    };
    const auto written = write_activation_transaction(transaction);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto reread = read_activation_transaction();
    if (!reread.has_value() || reread->state != ActivationTransactionState::pending ||
        !current_policy_witnesses_match(reread->witness, transaction.witness)) {
        return std::unexpected{Error::denied};
    }
    return reread;
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
auto LifecycleRecordTestAccess::write_transaction(const LifecycleRecordTestPaths &paths,
                                                  const ActivationTransaction &transaction)
    -> Result<void> {
    const auto encoded = encode_activation_transaction(transaction);
    if (!encoded.has_value() || paths.transaction.filename().empty()) {
        return std::unexpected{encoded.has_value() ? Error::invalid_input : encoded.error()};
    }
    const Descriptor directory{::open(paths.transaction.parent_path().c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat metadata{};
    if (::fstat(directory.get(), &metadata) != 0 || !valid_state_parent(metadata, ::geteuid())) {
        return std::unexpected{Error::denied};
    }
    return write_record(directory.get(), paths.transaction.filename().string(), *encoded);
}

auto LifecycleRecordTestAccess::read_transaction(const LifecycleRecordTestPaths &paths)
    -> Result<ActivationTransaction> {
    if (paths.transaction.filename().empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const Descriptor directory{::open(paths.transaction.parent_path().c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat metadata{};
    if (::fstat(directory.get(), &metadata) != 0 || !valid_state_parent(metadata, ::geteuid())) {
        return std::unexpected{Error::denied};
    }
    const auto contents =
        read_record(directory.get(), paths.transaction.filename().string(), ::geteuid());
    return contents.has_value() ? parse_activation_transaction(*contents)
                                : Result<ActivationTransaction>{std::unexpected{contents.error()}};
}

auto LifecycleRecordTestAccess::begin_pending_transaction(const LifecycleRecordTestPaths &paths,
                                                          const CurrentPolicyWitness &captured,
                                                          const CurrentPolicyWitness &refreshed,
                                                          const Result<void> &closed_broker)
    -> Result<ActivationTransaction> {
    const auto published = read_witness(paths);
    if (!published.has_value() || !current_policy_witnesses_match(*published, captured) ||
        !current_policy_witnesses_match(captured, refreshed) || !closed_broker.has_value()) {
        return std::unexpected{Error::denied};
    }
    const ActivationTransaction transaction{
        .state = ActivationTransactionState::pending,
        .witness = refreshed,
    };
    const auto written = write_transaction(paths, transaction);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto reread = read_transaction(paths);
    if (!reread.has_value() || reread->state != ActivationTransactionState::pending ||
        !current_policy_witnesses_match(reread->witness, transaction.witness)) {
        return std::unexpected{Error::denied};
    }
    return reread;
}
#endif

} // namespace omarchy::privilege
