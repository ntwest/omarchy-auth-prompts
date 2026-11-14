#include "current_policy_witness.hpp"

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
#include "activation_transaction.hpp"
#endif
#include "authority_instance.hpp"
#include "broker.hpp"
#include "lifecycle_lock.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_record_bytes{4'096U};
constexpr std::size_t maximum_policy_input_bytes{1'048'576U};
constexpr std::string_view witness_directory{"/run/omarchy-privilege-broker"};
constexpr std::string_view witness_name{"current-policy-witness-v1"};
constexpr std::string_view lifecycle_lock_directory{"/run/omarchy-privilege"};
constexpr std::string_view lifecycle_lock_name{"authentication.lock"};
constexpr std::string_view root_policy_path{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr std::string_view public_enrollment_path{
    "/etc/omarchy-privilege/public-enrollment-v2.json"};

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

[[nodiscard]] auto hex_value(const char character) noexcept -> unsigned int {
    if (character >= '0' && character <= '9') {
        return static_cast<unsigned int>(character - '0');
    }
    if (character >= 'a' && character <= 'f') {
        return static_cast<unsigned int>(character - 'a' + 10);
    }
    return 16U;
}

[[nodiscard]] auto encode_hex(const Bytes &value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string encoded;
    encoded.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned int>(byte);
        encoded.push_back(digits[number >> 4U]);
        encoded.push_back(digits[number & 0x0fU]);
    }
    return encoded;
}

[[nodiscard]] auto parse_hex(const std::string_view value, const std::size_t expected_bytes)
    -> Result<Bytes> {
    if (value.size() != expected_bytes * 2U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(expected_bytes);
    for (std::size_t index{}; index < value.size(); index += 2U) {
        const unsigned int high = hex_value(value[index]);
        const unsigned int low = hex_value(value[index + 1U]);
        if (high > 15U || low > 15U) {
            return std::unexpected{Error::invalid_input};
        }
        result.push_back(static_cast<std::byte>((high << 4U) | low));
    }
    return result;
}

[[nodiscard]] auto parse_positive_u64(const std::string_view value) -> Result<PolicyGeneration> {
    if (value.empty() || value.front() == '0') {
        return std::unexpected{Error::invalid_input};
    }
    PolicyGeneration result{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), result);
    if (error != std::errc{} || end != value.data() + value.size() || result == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

[[nodiscard]] auto valid_witness(const CurrentPolicyWitness &witness) noexcept -> bool {
    return witness.profile.value.size() == 64U && witness.boot.value.size() == 32U &&
           witness.root_policy_digest.size() == 32U &&
           witness.public_enrollment_digest.size() == 32U &&
           witness.authority_record_digest.size() == 32U && witness.profile_epoch != 0U &&
           witness.profile_epoch == witness.authority_instance_generation &&
           witness.profile_epoch == witness.root_policy_generation;
}

[[nodiscard]] auto same_witness(const CurrentPolicyWitness &left,
                                const CurrentPolicyWitness &right) noexcept -> bool {
    return left.profile.value == right.profile.value && left.profile_epoch == right.profile_epoch &&
           left.authority_instance_generation == right.authority_instance_generation &&
           left.root_policy_generation == right.root_policy_generation &&
           left.boot.value == right.boot.value &&
           left.root_policy_digest == right.root_policy_digest &&
           left.public_enrollment_digest == right.public_enrollment_digest &&
           left.authority_record_digest == right.authority_record_digest;
}

[[nodiscard]] auto same_route(const RouteEnrollment &left, const RouteEnrollment &right) -> bool {
    const Route &a = left.route;
    const Route &b = right.route;
    return a.id.value == b.id.value && a.profile.value == b.profile.value &&
           a.requester.pinned_key == b.requester.pinned_key &&
           a.target.pinned_key == b.target.pinned_key && a.seat.pinned_key == b.seat.pinned_key &&
           a.selected_key.value == b.selected_key.value &&
           a.policy_generation == b.policy_generation &&
           a.remaining_lifetime == b.remaining_lifetime &&
           left.requester_broker.pinned_key == right.requester_broker.pinned_key &&
           left.target_broker.pinned_key == right.target_broker.pinned_key &&
           left.seat_broker.pinned_key == right.seat_broker.pinned_key &&
           left.caller_uids == right.caller_uids &&
           left.administrator_uids == right.administrator_uids &&
           left.seat_key_choice == right.seat_key_choice &&
           left.allowed_keys.size() == right.allowed_keys.size() &&
           std::ranges::equal(left.allowed_keys, right.allowed_keys,
                              [](const HardwareKeyFingerprint &x, const HardwareKeyFingerprint &y) {
                                  return x.value == y.value;
                              });
}

[[nodiscard]] auto same_root_policy(const RootPolicy &left, const RootPolicy &right) -> bool {
    const BrokerLimits &a = left.limits();
    const BrokerLimits &b = right.limits();
    return left.boot_identity().value == right.boot_identity().value &&
           left.profile().value == right.profile().value &&
           left.policy_generation() == right.policy_generation() &&
           a.maximum_route_lifetime == b.maximum_route_lifetime &&
           a.maximum_approval_lifetime == b.maximum_approval_lifetime &&
           a.maximum_pending_jobs_per_uid == b.maximum_pending_jobs_per_uid &&
           a.maximum_active_routes_per_uid == b.maximum_active_routes_per_uid &&
           left.routes().size() == right.routes().size() &&
           std::ranges::equal(left.routes(), right.routes(), same_route) &&
           left.displayed_keys().size() == right.displayed_keys().size() &&
           std::ranges::equal(left.displayed_keys(), right.displayed_keys(),
                              [](const DisplayedHardwareKeyEnrollment &a,
                                 const DisplayedHardwareKeyEnrollment &b) {
                                  return a.label == b.label &&
                                         a.fingerprint.value == b.fingerprint.value &&
                                         a.public_key == b.public_key;
                              });
}

[[nodiscard]] auto witness_matches_closed_bindings(const CurrentPolicyWitness &witness,
                                                   const RootPolicy &policy,
                                                   const PreparedAuthorityInstance &prepared)
    -> bool {
    return witness.profile.value == policy.profile().value &&
           witness.profile.value == prepared.profile().value &&
           witness.profile_epoch == policy.policy_generation() &&
           witness.profile_epoch == prepared.policy_generation() &&
           witness.authority_instance_generation == prepared.policy_generation() &&
           witness.root_policy_generation == policy.policy_generation() &&
           witness.boot.value == policy.boot_identity().value &&
           witness.authority_record_digest == prepared.authority_record_digest();
}

[[nodiscard]] auto next_value(const std::string_view contents, std::size_t &offset,
                              const std::string_view key) -> Result<std::string_view> {
    if (contents.size() - offset < key.size() + 2U || contents.substr(offset, key.size()) != key ||
        contents[offset + key.size()] != '=') {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t value_start = offset + key.size() + 1U;
    const std::size_t line_end = contents.find('\n', value_start);
    if (line_end == std::string_view::npos || line_end == value_start) {
        return std::unexpected{Error::invalid_input};
    }
    offset = line_end + 1U;
    return contents.substr(value_start, line_end - value_start);
}

[[nodiscard]] auto parse_witness_values(const std::string_view contents, std::size_t &offset)
    -> Result<CurrentPolicyWitness> {
    const auto profile = next_value(contents, offset, "profile_id");
    const auto epoch = next_value(contents, offset, "profile_epoch");
    const auto authority_generation = next_value(contents, offset, "active_instance_generation");
    const auto root_generation = next_value(contents, offset, "root_policy_generation");
    const auto boot = next_value(contents, offset, "boot_sha256");
    const auto policy = next_value(contents, offset, "root_policy_sha256");
    const auto enrollment = next_value(contents, offset, "public_enrollment_sha256");
    const auto authority = next_value(contents, offset, "authority_instance_sha256");
    if (!profile.has_value() || !epoch.has_value() || !authority_generation.has_value() ||
        !root_generation.has_value() || !boot.has_value() || !policy.has_value() ||
        !enrollment.has_value() || !authority.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    auto profile_bytes = parse_hex(*profile, 64U);
    auto boot_bytes = parse_hex(*boot, 32U);
    auto policy_bytes = parse_hex(*policy, 32U);
    auto enrollment_bytes = parse_hex(*enrollment, 32U);
    auto authority_bytes = parse_hex(*authority, 32U);
    auto profile_epoch = parse_positive_u64(*epoch);
    auto active_generation = parse_positive_u64(*authority_generation);
    auto policy_generation = parse_positive_u64(*root_generation);
    if (!profile_bytes.has_value() || !boot_bytes.has_value() || !policy_bytes.has_value() ||
        !enrollment_bytes.has_value() || !authority_bytes.has_value() ||
        !profile_epoch.has_value() || !active_generation.has_value() ||
        !policy_generation.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    CurrentPolicyWitness witness{
        .profile = {.value = std::move(*profile_bytes)},
        .profile_epoch = *profile_epoch,
        .authority_instance_generation = *active_generation,
        .root_policy_generation = *policy_generation,
        .boot = {.value = std::move(*boot_bytes)},
        .root_policy_digest = std::move(*policy_bytes),
        .public_enrollment_digest = std::move(*enrollment_bytes),
        .authority_record_digest = std::move(*authority_bytes),
    };
    if (!valid_witness(witness)) {
        return std::unexpected{Error::invalid_input};
    }
    return witness;
}

[[nodiscard]] auto root_owned_directory(const std::filesystem::path &directory,
                                        const bool require_0700) -> Result<Descriptor> {
    if (::geteuid() != 0 || !directory.is_absolute() || directory != directory.lexically_normal()) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const std::filesystem::path &component : directory.relative_path()) {
        if (component.empty() || component == "." || component == "..") {
            return std::unexpected{Error::invalid_input};
        }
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
    if (::fstat(current.get(), &metadata) != 0 ||
        (require_0700 && (metadata.st_mode & 0777U) != 0700U)) {
        return std::unexpected{Error::denied};
    }
    return current;
}

[[nodiscard]] auto read_regular(const int directory, const std::string_view name,
                                const std::size_t maximum_bytes, const uid_t expected_owner,
                                const bool require_private) -> Result<std::string> {
    const Descriptor file{::openat(directory, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != expected_owner || metadata.st_nlink != 1 ||
        (require_private ? (metadata.st_mode & 0777U) != 0600U
                         : (metadata.st_mode & 0022U) != 0U)) {
        return std::unexpected{Error::denied};
    }
    std::string result;
    result.reserve(maximum_bytes);
    std::array<char, 1024U> buffer{};
    while (result.size() <= maximum_bytes) {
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
        if (size > maximum_bytes - result.size()) {
            return std::unexpected{Error::denied};
        }
        result.append(buffer.data(), size);
    }
    return result;
}

[[nodiscard]] auto read_root_owned_file(const std::filesystem::path &path,
                                        const std::size_t maximum_bytes) -> Result<std::string> {
    const auto directory = root_owned_directory(path.parent_path(), false);
    if (!directory.has_value() || path.filename().empty()) {
        return std::unexpected{directory.has_value() ? Error::invalid_input : directory.error()};
    }
    return read_regular(directory->get(), path.filename().string(), maximum_bytes, 0U, false);
}

[[nodiscard]] auto acquire_lifecycle_read_lock() -> Result<Descriptor> {
    const auto directory =
        root_owned_directory(std::filesystem::path{lifecycle_lock_directory}, true);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    Descriptor lock{::openat(directory->get(), std::string{lifecycle_lock_name}.c_str(),
                             O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (lock.get() < 0 || ::fstat(lock.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || metadata.st_nlink != 1 || (metadata.st_mode & 0777U) != 0600U) {
        return std::unexpected{Error::denied};
    }
    while (::flock(lock.get(), LOCK_SH) != 0) {
        if (errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
    return lock;
}

[[nodiscard]] auto temporary_name() -> Result<std::string> {
    std::array<std::uint8_t, 16U> random{};
    if (::getrandom(random.data(), random.size(), 0) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string name{".lifecycle-"};
    name.reserve(name.size() + random.size() * 2U);
    for (const std::uint8_t value : random) {
        name.push_back(digits[value >> 4U]);
        name.push_back(digits[value & 0x0fU]);
    }
    return name;
}

[[nodiscard]] auto write_regular(const int directory, const std::string_view name,
                                 const std::string_view contents) -> Result<void> {
    const auto temporary = temporary_name();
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
    if (::fsync(file.get()) != 0) {
        (void)::unlinkat(directory, temporary->c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    file.reset();
    if (::syscall(SYS_renameat2, directory, temporary->c_str(), directory,
                  std::string{name}.c_str(), 0U) != 0) {
        (void)::unlinkat(directory, temporary->c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    if (::fsync(directory) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

[[nodiscard]] auto publish_witness_if_current(const int directory, const std::string_view name,
                                              const CurrentPolicyWitness &captured,
                                              const CurrentPolicyWitness &refreshed)
    -> Result<void> {
    if (!same_witness(captured, refreshed)) {
        return std::unexpected{Error::denied};
    }
    const auto encoded = encode_current_policy_witness(refreshed);
    if (!encoded.has_value()) {
        return std::unexpected{encoded.error()};
    }
    return write_regular(directory, name, *encoded);
}

[[nodiscard]] auto policy_from_raw_root_policy(const std::string &raw) -> Result<RootPolicy> {
    Bytes document;
    document.reserve(raw.size());
    for (const char value : raw) {
        document.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return parse_root_policy_document(document);
}

} // namespace

auto encode_current_policy_witness(const CurrentPolicyWitness &witness) -> Result<std::string> {
    if (!valid_witness(witness)) {
        return std::unexpected{Error::invalid_input};
    }
    std::string result;
    result.reserve(800U);
    result += "profile_id=" + encode_hex(witness.profile.value) + '\n';
    result += "profile_epoch=" + std::to_string(witness.profile_epoch) + '\n';
    result +=
        "active_instance_generation=" + std::to_string(witness.authority_instance_generation) +
        '\n';
    result += "root_policy_generation=" + std::to_string(witness.root_policy_generation) + '\n';
    result += "boot_sha256=" + encode_hex(witness.boot.value) + '\n';
    result += "root_policy_sha256=" + encode_hex(witness.root_policy_digest) + '\n';
    result += "public_enrollment_sha256=" + encode_hex(witness.public_enrollment_digest) + '\n';
    result += "authority_instance_sha256=" + encode_hex(witness.authority_record_digest) + '\n';
    if (result.size() > maximum_record_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

auto parse_current_policy_witness(const std::string_view contents) -> Result<CurrentPolicyWitness> {
    if (contents.empty() || contents.size() > maximum_record_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t offset{};
    auto witness = parse_witness_values(contents, offset);
    if (!witness.has_value() || offset != contents.size()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto canonical = encode_current_policy_witness(*witness);
    if (!canonical.has_value() || *canonical != contents) {
        return std::unexpected{Error::invalid_input};
    }
    return witness;
}

namespace {

[[nodiscard]] auto capture_current_policy_witness_locked() -> Result<CurrentPolicyWitness> {
    const auto prepared = load_prepared_instance();
    if (!prepared.has_value() || !verify_prepared_instance(*prepared).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto raw_policy =
        read_root_owned_file(std::filesystem::path{root_policy_path}, maximum_policy_input_bytes);
    const auto raw_enrollment = read_root_owned_file(std::filesystem::path{public_enrollment_path},
                                                     maximum_policy_input_bytes);
    const auto loaded_policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto parsed_policy = raw_policy.has_value()
                                   ? policy_from_raw_root_policy(*raw_policy)
                                   : Result<RootPolicy>{std::unexpected{raw_policy.error()}};
    const auto boot = current_boot_identity();
    const auto epoch = current_profile_epoch();
    if (!raw_policy.has_value() || !raw_enrollment.has_value() || !loaded_policy.has_value() ||
        !parsed_policy.has_value() || !boot.has_value() || !epoch.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (loaded_policy->profile().value != parsed_policy->profile().value ||
        loaded_policy->boot_identity().value != parsed_policy->boot_identity().value ||
        loaded_policy->policy_generation() != parsed_policy->policy_generation() ||
        loaded_policy->profile().value != prepared->profile().value ||
        loaded_policy->boot_identity().value != boot->value ||
        *epoch != prepared->policy_generation() || *epoch != loaded_policy->policy_generation() ||
        !verify_prepared_instance(*prepared).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto policy_digest = authority_record_digest(*raw_policy);
    const auto enrollment_digest = authority_record_digest(*raw_enrollment);
    if (!policy_digest.has_value() || !enrollment_digest.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    return CurrentPolicyWitness{
        .profile = loaded_policy->profile(),
        .profile_epoch = *epoch,
        .authority_instance_generation = prepared->policy_generation(),
        .root_policy_generation = loaded_policy->policy_generation(),
        .boot = *boot,
        .root_policy_digest = *policy_digest,
        .public_enrollment_digest = *enrollment_digest,
        .authority_record_digest = prepared->authority_record_digest(),
    };
}

} // namespace

namespace detail {
auto same_root_policy_for_testing(const RootPolicy &left, const RootPolicy &right) -> bool {
    return same_root_policy(left, right);
}
} // namespace detail

auto capture_current_policy_witness() -> Result<CurrentPolicyWitness> {
    const auto lock = acquire_lifecycle_read_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    return capture_current_policy_witness_locked();
}

auto capture_current_policy_witness_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness> {
    if (!lock.valid()) {
        return std::unexpected{Error::denied};
    }
    return capture_current_policy_witness_locked();
}

auto read_published_current_policy_witness_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness> {
    if (!lock.valid()) {
        return std::unexpected{Error::denied};
    }
    const auto directory = root_owned_directory(std::filesystem::path{witness_directory}, false);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto contents =
        read_regular(directory->get(), witness_name, maximum_record_bytes, 0U, true);
    return contents.has_value() ? parse_current_policy_witness(*contents)
                                : Result<CurrentPolicyWitness>{std::unexpected{contents.error()}};
}

auto verify_published_witness_for_active_handoff_with_lock(const LifecycleWriteLock &lock)
    -> Result<CurrentPolicyWitness> {
    if (!lock.valid()) {
        return std::unexpected{Error::denied};
    }
    const auto published = read_published_current_policy_witness_with_lock(lock);
    const auto active = load_active_instance();
    const auto raw_policy =
        read_root_owned_file(std::filesystem::path{root_policy_path}, maximum_policy_input_bytes);
    const auto raw_enrollment = read_root_owned_file(std::filesystem::path{public_enrollment_path},
                                                     maximum_policy_input_bytes);
    const auto loaded_policy = RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    const auto parsed_policy = raw_policy.has_value()
                                   ? policy_from_raw_root_policy(*raw_policy)
                                   : Result<RootPolicy>{std::unexpected{raw_policy.error()}};
    const auto boot = current_boot_identity();
    const auto epoch = current_profile_epoch();
    if (!published.has_value() || !active.has_value() || !raw_policy.has_value() ||
        !raw_enrollment.has_value() || !loaded_policy.has_value() || !parsed_policy.has_value() ||
        !boot.has_value() || !epoch.has_value() || !verify_instance(*active).has_value() ||
        !verify_active_instance_record_digest(*active, published->authority_record_digest)
             .has_value() ||
        !same_root_policy(*loaded_policy, *parsed_policy)) {
        return std::unexpected{Error::denied};
    }
    const auto policy_digest = authority_record_digest(*raw_policy);
    const auto enrollment_digest = authority_record_digest(*raw_enrollment);
    if (!policy_digest.has_value() || !enrollment_digest.has_value() ||
        published->profile.value != active->profile.value ||
        published->profile.value != loaded_policy->profile().value ||
        published->profile_epoch != *epoch ||
        published->authority_instance_generation != active->policy_generation ||
        published->root_policy_generation != loaded_policy->policy_generation() ||
        published->boot.value != boot->value ||
        published->boot.value != active->broker_boot_identity.value ||
        published->boot.value != loaded_policy->boot_identity().value ||
        published->root_policy_digest != *policy_digest ||
        published->public_enrollment_digest != *enrollment_digest) {
        return std::unexpected{Error::denied};
    }
    return published;
}

auto current_policy_witnesses_match(const CurrentPolicyWitness &left,
                                    const CurrentPolicyWitness &right) -> bool {
    return same_witness(left, right);
}

auto publish_current_policy_witness() -> Result<void> {
    const auto lock = acquire_lifecycle_read_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto captured = capture_current_policy_witness_locked();
    const auto refreshed = captured.has_value()
                               ? capture_current_policy_witness_locked()
                               : Result<CurrentPolicyWitness>{std::unexpected{captured.error()}};
    if (!captured.has_value() || !refreshed.has_value()) {
        return std::unexpected{captured.has_value() ? refreshed.error() : captured.error()};
    }
    const auto directory = root_owned_directory(std::filesystem::path{witness_directory}, false);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    return publish_witness_if_current(directory->get(), witness_name, *captured, *refreshed);
}

auto publish_current_policy_witness(const RootPolicy &policy,
                                    const PreparedAuthorityInstance &prepared) -> Result<void> {
    const auto lock = acquire_lifecycle_read_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto current_policy =
        RootPolicy::load_root_owned(std::filesystem::path{root_policy_path});
    if (!current_policy.has_value() || !same_root_policy(policy, *current_policy) ||
        !verify_prepared_instance(prepared).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto captured = capture_current_policy_witness_locked();
    const auto refreshed = captured.has_value()
                               ? capture_current_policy_witness_locked()
                               : Result<CurrentPolicyWitness>{std::unexpected{captured.error()}};
    if (!captured.has_value() || !refreshed.has_value()) {
        return std::unexpected{captured.has_value() ? refreshed.error() : captured.error()};
    }
    if (!witness_matches_closed_bindings(*captured, policy, prepared) ||
        !witness_matches_closed_bindings(*refreshed, policy, prepared)) {
        return std::unexpected{Error::denied};
    }
    const auto directory = root_owned_directory(std::filesystem::path{witness_directory}, false);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    return publish_witness_if_current(directory->get(), witness_name, *captured, *refreshed);
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_RECORD_TEST_HARNESS
auto LifecycleRecordTestAccess::write_witness(const LifecycleRecordTestPaths &paths,
                                              const CurrentPolicyWitness &witness) -> Result<void> {
    const auto encoded = encode_current_policy_witness(witness);
    if (!encoded.has_value() || paths.witness.filename().empty()) {
        return std::unexpected{encoded.has_value() ? Error::invalid_input : encoded.error()};
    }
    const Descriptor directory{::open(paths.witness.parent_path().c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return write_regular(directory.get(), paths.witness.filename().string(), *encoded);
}

auto LifecycleRecordTestAccess::read_witness(const LifecycleRecordTestPaths &paths)
    -> Result<CurrentPolicyWitness> {
    if (paths.witness.filename().empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const Descriptor directory{::open(paths.witness.parent_path().c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto contents = read_regular(directory.get(), paths.witness.filename().string(),
                                       maximum_record_bytes, ::geteuid(), true);
    return contents.has_value() ? parse_current_policy_witness(*contents)
                                : Result<CurrentPolicyWitness>{std::unexpected{contents.error()}};
}

auto LifecycleRecordTestAccess::publish_witness_if_current(const LifecycleRecordTestPaths &paths,
                                                           const CurrentPolicyWitness &captured,
                                                           const CurrentPolicyWitness &refreshed)
    -> Result<void> {
    if (paths.witness.filename().empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const Descriptor directory{::open(paths.witness.parent_path().c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return ::omarchy::privilege::publish_witness_if_current(
        directory.get(), paths.witness.filename().string(), captured, refreshed);
}
#endif

} // namespace omarchy::privilege
