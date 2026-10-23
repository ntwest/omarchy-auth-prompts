#include "policy_image.hpp"
#include "types.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <linux/fsverity.h>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::string_view, policy_source_directory_count> expected_sources{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

constexpr char profile_epoch_path[] = "/var/lib/omarchy-privilege/profile-epoch";

constexpr std::array<std::string_view, 7> unsupported_rule_tokens{
    "_KEEP", "polkit.spawn", "polkit.spawnSync", "require(", "load(", "eval(", "readFile(",
};

class Sha256 final {
  public:
    void update(std::string_view value) {
        for (const char value_byte : value) {
            update_byte(static_cast<unsigned char>(value_byte));
        }
    }

    void update(const Bytes &value) {
        for (const std::byte value_byte : value) {
            update_byte(std::to_integer<unsigned char>(value_byte));
        }
    }

    [[nodiscard]] auto finish() -> Bytes {
        const std::uint64_t original_bits = bit_count_;
        update_byte(0x80U);
        while (buffer_size_ != 56U) {
            update_byte(0U);
        }
        for (std::size_t index = 0U; index < 8U; ++index) {
            const auto shift = static_cast<unsigned int>((7U - index) * 8U);
            update_byte(static_cast<unsigned char>(original_bits >> shift));
        }
        Bytes result;
        result.reserve(32U);
        for (const std::uint32_t word : state_) {
            for (std::size_t index = 0U; index < 4U; ++index) {
                const auto shift = static_cast<unsigned int>((3U - index) * 8U);
                result.push_back(static_cast<std::byte>(word >> shift));
            }
        }
        return result;
    }

  private:
    static constexpr std::array<std::uint32_t, 64> round_constants{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
        0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
        0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
        0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
        0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
        0xc67178f2U,
    };

    [[nodiscard]] static auto rotate_right(const std::uint32_t value, const unsigned int bits)
        -> std::uint32_t {
        return (value >> bits) | (value << (32U - bits));
    }

    void update_byte(const unsigned char value) {
        buffer[buffer_size_] = value;
        ++buffer_size_;
        bit_count_ += 8U;
        if (buffer_size_ == buffer.size()) {
            transform();
            buffer_size_ = 0U;
        }
    }

    void transform() {
        std::array<std::uint32_t, 64> schedule{};
        for (std::size_t index = 0U; index < 16U; ++index) {
            const auto offset = index * 4U;
            schedule[index] = (static_cast<std::uint32_t>(buffer[offset]) << 24U) |
                              (static_cast<std::uint32_t>(buffer[offset + 1U]) << 16U) |
                              (static_cast<std::uint32_t>(buffer[offset + 2U]) << 8U) |
                              static_cast<std::uint32_t>(buffer[offset + 3U]);
        }
        for (std::size_t index = 16U; index < schedule.size(); ++index) {
            const std::uint32_t first = rotate_right(schedule[index - 15U], 7U) ^
                                        rotate_right(schedule[index - 15U], 18U) ^
                                        (schedule[index - 15U] >> 3U);
            const std::uint32_t second = rotate_right(schedule[index - 2U], 17U) ^
                                         rotate_right(schedule[index - 2U], 19U) ^
                                         (schedule[index - 2U] >> 10U);
            schedule[index] = schedule[index - 16U] + first + schedule[index - 7U] + second;
        }
        std::uint32_t a = state_[0];
        std::uint32_t b = state_[1];
        std::uint32_t c = state_[2];
        std::uint32_t d = state_[3];
        std::uint32_t e = state_[4];
        std::uint32_t f = state_[5];
        std::uint32_t g = state_[6];
        std::uint32_t h = state_[7];
        for (std::size_t index = 0U; index < schedule.size(); ++index) {
            const std::uint32_t sigma_one =
                rotate_right(e, 6U) ^ rotate_right(e, 11U) ^ rotate_right(e, 25U);
            const std::uint32_t choose = (e & f) ^ ((~e) & g);
            const std::uint32_t temporary_one =
                h + sigma_one + choose + round_constants[index] + schedule[index];
            const std::uint32_t sigma_zero =
                rotate_right(a, 2U) ^ rotate_right(a, 13U) ^ rotate_right(a, 22U);
            const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temporary_two = sigma_zero + majority;
            h = g;
            g = f;
            f = e;
            e = d + temporary_one;
            d = c;
            c = b;
            b = a;
            a = temporary_one + temporary_two;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<std::uint32_t, 8> state_{
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    std::array<unsigned char, 64> buffer{};
    std::size_t buffer_size_{};
    std::uint64_t bit_count_{};
};

auto contains_nul(const std::string &value) -> bool { return value.contains('\0'); }

auto valid_path(const std::filesystem::path &path) -> bool {
    return path.is_absolute() && !path.empty();
}

auto parse_epoch(const Bytes &contents) -> Result<PolicyGeneration> {
    if (contents.empty() || contents.size() > 21U ||
        std::to_integer<unsigned char>(contents.back()) != static_cast<unsigned char>('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    PolicyGeneration epoch{};
    for (std::size_t index = 0U; index + 1U < contents.size(); ++index) {
        const auto character = std::to_integer<unsigned char>(contents[index]);
        if (character < static_cast<unsigned char>('0') ||
            character > static_cast<unsigned char>('9')) {
            return std::unexpected{Error::invalid_input};
        }
        const auto digit =
            static_cast<PolicyGeneration>(character - static_cast<unsigned char>('0'));
        if (epoch > (std::numeric_limits<PolicyGeneration>::max() - digit) / 10U) {
            return std::unexpected{Error::invalid_input};
        }
        epoch = epoch * 10U + digit;
    }
    return epoch;
}

auto valid_sources(const ProfileSources &sources) -> bool {
    for (std::size_t index = 0U; index < expected_sources.size(); ++index) {
        if (sources.source_directories[index] != expected_sources[index]) {
            return false;
        }
    }
    return sources.compiled_action_directory == expected_sources[6] &&
           sources.compiled_rules_directory == expected_sources[7] &&
           sources.source_build_path == "/usr/lib/polkit-1/polkitd";
}

auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    std::filesystem::path current = path.parent_path();
    while (!current.empty()) {
        struct stat metadata{};
        if (::lstat(current.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
            return false;
        }
        if (current == current.root_path()) {
            return true;
        }
        current = current.parent_path();
    }
    return false;
}

struct Enrollment final {
    Bytes source_tree_digest;
    Bytes review_evidence_digest;
    std::vector<ExecutableActionMapping> mappings;
};

auto read_regular_file(const std::filesystem::path &path, const bool root_owned) -> Result<Bytes> {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        (root_owned && !secure_root_ancestors(path))) {
        return std::unexpected{Error::denied};
    }
    const auto mode = static_cast<unsigned int>(metadata.st_mode);
    const auto unsafe_write_bits =
        static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH);
    if (root_owned && (metadata.st_uid != 0 || (mode & unsafe_write_bits) != 0U)) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 || opened_metadata.st_dev != metadata.st_dev ||
        opened_metadata.st_ino != metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    Bytes result;
    std::array<unsigned char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        const auto byte_count = static_cast<std::size_t>(count);
        result.reserve(result.size() + byte_count);
        for (std::size_t index = 0U; index < byte_count; ++index) {
            result.push_back(static_cast<std::byte>(buffer[index]));
        }
    }
    if (::close(descriptor) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return result;
}

auto hex_value(const char value) -> unsigned char {
    if (value >= '0' && value <= '9') {
        return static_cast<unsigned char>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<unsigned char>(value - 'a' + 10);
    }
    return 0xffU;
}

auto decode_digest(const std::string_view value) -> Result<Bytes> {
    if (value.size() != 64U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(32U);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        const unsigned char high = hex_value(value[index]);
        const unsigned char low = hex_value(value[index + 1U]);
        if (high == 0xffU || low == 0xffU) {
            return std::unexpected{Error::invalid_input};
        }
        const auto byte_value =
            (static_cast<std::uint32_t>(high) << 4U) | static_cast<std::uint32_t>(low);
        result.push_back(static_cast<std::byte>(byte_value));
    }
    return result;
}

auto parse_mapping(const std::string_view value) -> Result<ExecutableActionMapping> {
    const std::size_t first = value.find('|');
    const std::size_t second =
        first == std::string_view::npos ? first : value.find('|', first + 1U);
    if (first == std::string_view::npos || second == std::string_view::npos ||
        value.find('|', second + 1U) != std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    ExecutableActionMapping mapping{
        .executable_path = std::filesystem::path{value.substr(0U, first)},
        .action_id = std::string{value.substr(first + 1U, second - first - 1U)},
        .argv1 = std::string{value.substr(second + 1U)},
        .reviewed = true,
    };
    if (!valid_path(mapping.executable_path) ||
        mapping.action_id != "org.freedesktop.policykit.exec" || contains_nul(mapping.action_id) ||
        mapping.argv1.empty() || contains_nul(mapping.argv1)) {
        return std::unexpected{Error::unsupported_operation};
    }
    return mapping;
}

auto duplicate_mapping(const std::vector<ExecutableActionMapping> &mappings) -> bool {
    return std::ranges::adjacent_find(mappings, [](const ExecutableActionMapping &left,
                                                   const ExecutableActionMapping &right) {
               return left.executable_path == right.executable_path && left.argv1 == right.argv1;
           }) != mappings.end();
}

auto parse_enrollment(const Bytes &contents) -> Result<Enrollment> {
    // INVARIANT: Bytes contains opaque file bytes; std::string preserves its exact byte count.
    const std::string text{reinterpret_cast<const char *>(contents.data()), contents.size()};
    std::vector<std::string_view> lines;
    std::size_t cursor{};
    while (cursor < text.size()) {
        const std::size_t next = text.find('\n', cursor);
        if (next == std::string::npos) {
            lines.push_back(std::string_view{text}.substr(cursor));
            break;
        }
        lines.push_back(std::string_view{text}.substr(cursor, next - cursor));
        cursor = next + 1U;
    }
    constexpr std::string_view source_prefix{"source_tree_sha256="};
    constexpr std::string_view review_prefix{"review_evidence_sha256="};
    constexpr std::string_view mapping_prefix{"mapping="};
    if (lines.size() < 4U || lines[0] != "version=1" || !lines[1].starts_with(source_prefix) ||
        !lines[2].starts_with(review_prefix)) {
        return std::unexpected{Error::invalid_input};
    }
    auto source_tree = decode_digest(lines[1].substr(source_prefix.size()));
    auto review = decode_digest(lines[2].substr(review_prefix.size()));
    if (!source_tree.has_value() || !review.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Enrollment enrollment{
        .source_tree_digest = std::move(*source_tree),
        .review_evidence_digest = std::move(*review),
        .mappings = {},
    };
    for (std::size_t index = 3U; index < lines.size(); ++index) {
        if (!lines[index].starts_with(mapping_prefix)) {
            return std::unexpected{Error::invalid_input};
        }
        auto mapping = parse_mapping(lines[index].substr(mapping_prefix.size()));
        if (!mapping.has_value()) {
            return std::unexpected{mapping.error()};
        }
        enrollment.mappings.push_back(std::move(*mapping));
    }
    std::ranges::sort(enrollment.mappings, [](const ExecutableActionMapping &left,
                                              const ExecutableActionMapping &right) {
        if (left.executable_path != right.executable_path) {
            return left.executable_path.native() < right.executable_path.native();
        }
        return left.argv1 < right.argv1;
    });
    if (enrollment.mappings.empty() || duplicate_mapping(enrollment.mappings)) {
        return std::unexpected{Error::unsupported_operation};
    }
    return enrollment;
}

auto collect_entries(const std::filesystem::path &source)
    -> Result<std::vector<std::filesystem::path>> {
    std::error_code error;
    std::vector<std::filesystem::path> entries;
    std::filesystem::recursive_directory_iterator iterator{source, error};
    if (error) {
        return std::unexpected{Error::unavailable};
    }
    const std::filesystem::recursive_directory_iterator end{};
    while (iterator != end) {
        entries.push_back(iterator->path());
        iterator.increment(error);
        if (error) {
            return std::unexpected{Error::unavailable};
        }
    }
    std::ranges::sort(
        entries, [&source](const std::filesystem::path &left, const std::filesystem::path &right) {
            return left.lexically_relative(source).generic_string() <
                   right.lexically_relative(source).generic_string();
        });
    return entries;
}

auto hash_entry(Sha256 &digest, const std::filesystem::path &source,
                const std::filesystem::path &entry) -> Result<void> {
    std::error_code error;
    const std::filesystem::file_status status = std::filesystem::symlink_status(entry, error);
    if (error || std::filesystem::is_symlink(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    digest.update(entry.lexically_relative(source).generic_string());
    digest.update("\n");
    if (std::filesystem::is_directory(status)) {
        digest.update("directory\n");
        return {};
    }
    if (!std::filesystem::is_regular_file(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    auto contents = read_regular_file(entry, false);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    // INVARIANT: the rule scanner interprets each regular file as the source bytes it hashes.
    const std::string content{reinterpret_cast<const char *>(contents->data()), contents->size()};
    if (entry.extension() == ".rules" &&
        std::ranges::any_of(unsupported_rule_tokens, [&content](const std::string_view token) {
            return content.contains(token);
        })) {
        return std::unexpected{Error::unsupported_operation};
    }
    digest.update("file\n");
    digest.update(*contents);
    return {};
}

auto hash_source_directory(Sha256 &digest, const std::filesystem::path &source,
                           const std::size_t source_index) -> Result<void> {
    std::error_code error;
    const std::filesystem::file_status status = std::filesystem::symlink_status(source, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        return std::unexpected{Error::unavailable};
    }
    digest.update("source:");
    digest.update(std::to_string(source_index));
    digest.update("\n");
    if (error == std::errc::no_such_file_or_directory ||
        status.type() == std::filesystem::file_type::not_found) {
        digest.update("absent\n");
        return {};
    }
    if (!std::filesystem::is_directory(status) || std::filesystem::is_symlink(status)) {
        return std::unexpected{Error::unsupported_operation};
    }
    auto entries = collect_entries(source);
    if (!entries.has_value()) {
        return std::unexpected{entries.error()};
    }
    for (const std::filesystem::path &entry : *entries) {
        auto result = hash_entry(digest, source, entry);
        if (!result.has_value()) {
            return result;
        }
    }
    return {};
}

auto source_tree_digest(const ProfileSources &sources) -> Result<Bytes> {
    Sha256 digest;
    for (std::size_t index = 0U; index < sources.source_directories.size(); ++index) {
        auto result = hash_source_directory(digest, sources.source_directories[index], index);
        if (!result.has_value()) {
            return std::unexpected{result.error()};
        }
    }
    return digest.finish();
}

auto measured_image(const std::filesystem::path &image) -> Result<ImageMeasurement> {
    struct stat expected_metadata{};
    if (::lstat(image.c_str(), &expected_metadata) != 0 || !S_ISREG(expected_metadata.st_mode) ||
        expected_metadata.st_uid != 0 || !secure_root_ancestors(image) ||
        (static_cast<unsigned int>(expected_metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(image.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 ||
        opened_metadata.st_dev != expected_metadata.st_dev ||
        opened_metadata.st_ino != expected_metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    Sha256 hasher;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        hasher.update(std::string_view{buffer.data(), static_cast<std::size_t>(count)});
    }
    alignas(fsverity_digest) std::array<unsigned char, sizeof(fsverity_digest) + 64U> measurement{};
    // INVARIANT: buffer is aligned and begins with fsverity_digest followed by flexible bytes.
    auto *const header = reinterpret_cast<fsverity_digest *>(measurement.data());
    header->digest_size = 64U;
    const int ioctl_result = ::ioctl(descriptor, FS_IOC_MEASURE_VERITY, header);
    const int close_result = ::close(descriptor);
    if (ioctl_result != 0 || close_result != 0 || header->digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    Bytes verity_digest;
    verity_digest.reserve(header->digest_size);
    for (std::size_t index = 0U; index < header->digest_size; ++index) {
        verity_digest.push_back(
            static_cast<std::byte>(measurement[sizeof(fsverity_digest) + index]));
    }
    return ImageMeasurement{
        .digest = hasher.finish(),
        .verity_digest = std::move(verity_digest),
        .device = static_cast<std::uint64_t>(opened_metadata.st_dev),
        .inode = static_cast<std::uint64_t>(opened_metadata.st_ino),
    };
}

auto profile_epoch() -> Result<PolicyGeneration> {
    const std::filesystem::path path{profile_epoch_path};
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0) {
        if (errno == ENOENT) {
            return 0U;
        }
        return std::unexpected{Error::unavailable};
    }
    auto contents = read_regular_file(path, true);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    return parse_epoch(*contents);
}

auto profile_id(const Bytes &image, const Bytes &verity) -> ProfileId {
    Bytes value = image;
    value.insert(value.end(), verity.begin(), verity.end());
    return ProfileId{.value = std::move(value)};
}

} // namespace

auto capture_profile(const ProfileSources &sources) -> Result<ProfileManifest> {
    if (::geteuid() != 0 || !valid_sources(sources) || !valid_path(sources.image_path) ||
        !valid_path(sources.enrollment_path) || !valid_path(sources.review_evidence_path)) {
        return std::unexpected{Error::denied};
    }
    auto enrollment_contents = read_regular_file(sources.enrollment_path, true);
    auto review_evidence = read_regular_file(sources.review_evidence_path, true);
    if (!enrollment_contents.has_value() || !review_evidence.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto enrollment = parse_enrollment(*enrollment_contents);
    auto actual_source_tree = source_tree_digest(sources);
    auto actual_image = measured_image(sources.image_path);
    auto epoch = profile_epoch();
    auto boot = current_boot_identity();
    if (!enrollment.has_value() || !actual_source_tree.has_value() || !actual_image.has_value() ||
        !epoch.has_value() || !boot.has_value()) {
        return std::unexpected{Error::unsupported_operation};
    }
    Sha256 review_hasher;
    review_hasher.update(*review_evidence);
    Bytes review_digest = review_hasher.finish();
    if (enrollment->source_tree_digest != *actual_source_tree ||
        enrollment->review_evidence_digest != review_digest) {
        return std::unexpected{Error::denied};
    }
    return ProfileManifest{
        .id = profile_id(actual_image->digest, actual_image->verity_digest),
        .source_directories = sources.source_directories,
        .compiled_action_directory = sources.compiled_action_directory,
        .compiled_rules_directory = sources.compiled_rules_directory,
        .source_build_path = sources.source_build_path,
        .image_path = sources.image_path,
        .enrollment_path = sources.enrollment_path,
        .review_evidence_path = sources.review_evidence_path,
        .source_tree_digest = std::move(*actual_source_tree),
        .image_digest = std::move(actual_image->digest),
        .verity_digest = std::move(actual_image->verity_digest),
        .reviewed_non_retention_evidence = std::move(review_digest),
        .mappings = std::move(enrollment->mappings),
        .capture_epoch = *epoch,
        .capture_boot_identity = std::move(*boot),
    };
}

auto measure_profile_sources(const ProfileSources &sources) -> Result<Bytes> {
    if (!valid_sources(sources)) {
        return std::unexpected{Error::invalid_input};
    }
    return source_tree_digest(sources);
}

auto measure_profile_image(const std::filesystem::path &image) -> Result<ImageMeasurement> {
    if (::geteuid() != 0 || !valid_path(image)) {
        return std::unexpected{Error::denied};
    }
    return measured_image(image);
}

auto current_boot_identity() -> Result<BootIdentity> {
    auto contents = read_regular_file("/proc/sys/kernel/random/boot_id", false);
    if (!contents.has_value() || contents->size() != 37U || contents->back() != std::byte{'\n'}) {
        return std::unexpected{Error::unavailable};
    }
    for (std::size_t index = 0; index < 36U; ++index) {
        const auto character =
            static_cast<char>(std::to_integer<unsigned char>((*contents)[index]));
        const bool separator = index == 8U || index == 13U || index == 18U || index == 23U;
        if ((separator && character != '-') || (!separator && hex_value(character) == 0xffU)) {
            return std::unexpected{Error::invalid_input};
        }
    }
    Sha256 digest;
    digest.update(*contents);
    return BootIdentity{.value = digest.finish()};
}

auto current_profile_epoch() -> Result<PolicyGeneration> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    return profile_epoch();
}

} // namespace omarchy::privilege
