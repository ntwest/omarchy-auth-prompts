#include "launcher.hpp"
#include "outcomes.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <barrier>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <poll.h>
#include <sched.h>
#include <string>
#include <string_view>
#include <sys/mount.h>
#include <sys/poll.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

template <typename Store>
concept accepts_raw_request_owner =
    requires(Store &store, const privilege::RequestId &id, const privilege::RequestOwner &owner) {
        store.record_prepared(id, owner);
    };

static_assert(!accepts_raw_request_owner<privilege::OutcomeStore>);
static_assert(!std::is_constructible_v<privilege::VerifiedRequestOwner, privilege::RequestOwner>);

constexpr int marker_descriptor{3};

[[nodiscard]] auto marker_write_failed() -> bool & {
    static bool failed{};
    return failed;
}

[[nodiscard]] auto activate_marker_channel(const uid_t owner) -> bool {
    struct stat metadata{};
    const int access = ::fcntl(marker_descriptor, F_GETFL);
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: unsigned conversion preserves flag bits; negative errors are
    // rejected before use. F_GETFD returns only FD_CLOEXEC, which fits int.
    const auto access_bits = static_cast<unsigned int>(access);
    const auto fd_bits = static_cast<unsigned int>(flags);
    if (access < 0 || flags < 0 || ::fstat(marker_descriptor, &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != owner || metadata.st_nlink != 0 ||
        (metadata.st_mode & 07777U) != 0600U || metadata.st_size != 0 ||
        ((access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_WRONLY) &&
         (access_bits & static_cast<unsigned int>(O_ACCMODE)) !=
             static_cast<unsigned int>(O_RDWR))) {
        return false;
    }
    return ::fcntl(marker_descriptor, F_SETFD,
                   static_cast<int>(fd_bits | static_cast<unsigned int>(FD_CLOEXEC))) == 0;
}

auto emit(const std::string_view name) -> void {
    const std::string record = "OMARCHY_PRIVILEGE_LAB " + std::string{name} + " passed\n";
    std::size_t written{};
    while (written < record.size()) {
        const auto count =
            ::write(marker_descriptor, record.data() + written, record.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            marker_write_failed() = true;
            std::cerr << "outcome marker write failed\n";
            return;
        }
        // INVARIANT: a positive write count fits the remaining record length.
        written += static_cast<std::size_t>(count);
    }
}

[[nodiscard]] auto marker_probe_enabled() -> bool {
    const char *const enabled = ::getenv("OMARCHY_PRIVILEGE_MARKER_PROBE");
    return ::geteuid() != 0 && enabled != nullptr && std::string_view{enabled} == "1";
}

[[nodiscard]] auto marker_probe() -> int {
    if (!activate_marker_channel(::geteuid())) {
        return EXIT_FAILURE;
    }
    const int flags = ::fcntl(marker_descriptor, F_GETFD);
    // INVARIANT: nonnegative descriptor flags preserve their bits as unsigned
    // int.
    if (flags < 0 ||
        (static_cast<unsigned int>(flags) & static_cast<unsigned int>(FD_CLOEXEC)) == 0U) {
        return EXIT_FAILURE;
    }
    emit("native_marker");
    if (marker_write_failed()) {
        return EXIT_FAILURE;
    }
    const auto child = ::fork();
    if (child < 0) {
        return EXIT_FAILURE;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        constexpr std::string_view forged{"OMARCHY_PRIVILEGE_LAB forged passed\n"};
        const bool blocked =
            ::write(marker_descriptor, forged.data(), forged.size()) < 0 && errno == EBADF;
        const bool printed =
            std::cmp_equal(::write(STDOUT_FILENO, forged.data(), forged.size()), forged.size());
        _exit(blocked && printed ? 0 : 1);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

[[nodiscard]] auto request(const unsigned char first) -> privilege::RequestId {
    privilege::RequestId id{};
    id.value.front() = static_cast<std::byte>(first);
    return id;
}

[[nodiscard]] auto observed_start_identity(privilege::ProcessId pid)
    -> std::optional<privilege::ProcessStartIdentity>;

[[nodiscard]] auto test_committed_child() -> privilege::ProcessIdentity {
    const auto start = observed_start_identity(static_cast<privilege::ProcessId>(::getpid()));
    return {
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = start.value_or(0U),
    };
}

[[nodiscard]] auto observed_start_identity(const privilege::ProcessId pid)
    -> std::optional<privilege::ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    if (!std::getline(input, line)) {
        return std::nullopt;
    }
    const std::size_t end = line.rfind(')');
    if (end == std::string::npos || end + 2U >= line.size()) {
        return std::nullopt;
    }
    std::size_t cursor = end + 2U;
    for (int field = 3; field < 22; ++field) {
        cursor = line.find(' ', cursor);
        if (cursor == std::string::npos) {
            return std::nullopt;
        }
        ++cursor;
        if (cursor >= line.size()) {
            return std::nullopt;
        }
    }
    privilege::ProcessStartIdentity start{};
    bool has_digit{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        const auto digit = static_cast<privilege::ProcessStartIdentity>(line[cursor] - '0');
        if (start > (std::numeric_limits<privilege::ProcessStartIdentity>::max() - digit) / 10U) {
            return std::nullopt;
        }
        start = start * 10U + digit;
        has_digit = true;
        ++cursor;
    }
    return has_digit && start != 0U ? std::optional{start} : std::nullopt;
}

[[nodiscard]] auto outcome_file_name(const privilege::RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{"o-"};
    result.reserve(34U);
    for (const std::byte value : id.value) {
        const auto byte = std::to_integer<unsigned int>(value);
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto old_v2_record(const privilege::RequestId &id) -> std::array<unsigned char, 31U> {
    std::array<unsigned char, 31U> result{};
    result[0] = 'O';
    result[1] = 'A';
    result[2] = 'P';
    result[3] = 'R';
    result[4] = 2U;
    result[5] = 3U;
    for (std::size_t index{}; index < id.value.size(); ++index) {
        result[index + 6U] = std::to_integer<unsigned char>(id.value[index]);
    }
    std::uint32_t checksum{2'166'136'261U};
    result[26] = 0U;
    for (std::size_t index{}; index < 27U; ++index) {
        checksum ^= result[index];
        checksum *= 16'777'619U;
    }
    result[27] = static_cast<unsigned char>(checksum >> 24U);
    result[28] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    result[29] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    result[30] = static_cast<unsigned char>(checksum & 0xffU);
    return result;
}

template <std::size_t size>
auto store_u64(std::array<unsigned char, size> &record, const std::size_t offset,
               const std::uint64_t value) -> void {
    for (std::size_t index{}; index < 8U; ++index) {
        const auto shift = static_cast<unsigned int>((7U - index) * 8U);
        record[offset + index] = static_cast<unsigned char>(value >> shift);
    }
}

template <std::size_t size>
[[nodiscard]] auto load_u64(const std::array<unsigned char, size> &record, const std::size_t offset)
    -> std::uint64_t {
    std::uint64_t value{};
    for (std::size_t index{}; index < 8U; ++index) {
        value = (value << 8U) | record[offset + index];
    }
    return value;
}

template <std::size_t size>
[[nodiscard]] auto record_checksum_matches(const std::array<unsigned char, size> &record) -> bool {
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    return record[record.size() - 4U] == static_cast<unsigned char>(checksum >> 24U) &&
           record[record.size() - 3U] == static_cast<unsigned char>((checksum >> 16U) & 0xffU) &&
           record[record.size() - 2U] == static_cast<unsigned char>((checksum >> 8U) & 0xffU) &&
           record[record.size() - 1U] == static_cast<unsigned char>(checksum & 0xffU);
}

template <typename Modifier>
[[nodiscard]] auto rewrite_v3_record(const std::filesystem::path &path, Modifier modifier) -> bool {
    std::array<unsigned char, 79U> record{};
    std::ifstream input{path, std::ios::binary};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    input.read(reinterpret_cast<char *>(record.data()),
               static_cast<std::streamsize>(record.size()));
    if (!input || input.peek() != std::char_traits<char>::eof()) {
        return false;
    }
    modifier(record);
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    record[75U] = static_cast<unsigned char>(checksum >> 24U);
    record[76U] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    record[77U] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    record[78U] = static_cast<unsigned char>(checksum & 0xffU);
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    output.write(reinterpret_cast<const char *>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    return output.good();
}

[[nodiscard]] auto force_cross_boot_backward_clock(const std::filesystem::path &path) -> bool {
    constexpr std::size_t record_size{79U};
    constexpr std::size_t state_offset{5U};
    constexpr std::size_t boot_identity_offset{26U};
    constexpr std::size_t recorded_wall_offset{58U};
    constexpr std::size_t expiry_wall_offset{66U};
    constexpr std::size_t owner_offset{74U};
    constexpr unsigned char cancelled_state{2U};
    std::array<unsigned char, record_size> record{};
    std::ifstream input{path, std::ios::binary};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    input.read(reinterpret_cast<char *>(record.data()),
               static_cast<std::streamsize>(record.size()));
    if (!input || input.peek() != std::char_traits<char>::eof() || record[0] != 'O' ||
        record[1] != 'A' || record[2] != 'P' || record[3] != 'R' || record[4] != 3U ||
        record[state_offset] != cancelled_state || record[owner_offset] != 0U ||
        !record_checksum_matches(record)) {
        return false;
    }
    const unsigned char original_boot_byte{record[boot_identity_offset]};
    record[boot_identity_offset] ^= 1U;
    store_u64(record, recorded_wall_offset, std::numeric_limits<std::uint64_t>::max() - 1U);
    store_u64(record, expiry_wall_offset, std::numeric_limits<std::uint64_t>::max());
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    record[75U] = static_cast<unsigned char>(checksum >> 24U);
    record[76U] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    record[77U] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    record[78U] = static_cast<unsigned char>(checksum & 0xffU);
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    output.write(reinterpret_cast<const char *>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    return output.good() && record_checksum_matches(record) &&
           record[boot_identity_offset] != original_boot_byte &&
           load_u64(record, recorded_wall_offset) ==
               std::numeric_limits<std::uint64_t>::max() - 1U &&
           load_u64(record, expiry_wall_offset) == std::numeric_limits<std::uint64_t>::max();
}

[[nodiscard]] auto force_cross_boot_terminal_expiry(const std::filesystem::path &path) -> bool {
    constexpr std::size_t record_size{79U};
    constexpr std::size_t state_offset{5U};
    constexpr std::size_t boot_identity_offset{26U};
    constexpr std::size_t recorded_monotonic_offset{42U};
    constexpr std::size_t expiry_monotonic_offset{50U};
    constexpr std::size_t recorded_wall_offset{58U};
    constexpr std::size_t expiry_wall_offset{66U};
    constexpr std::size_t owner_offset{74U};
    constexpr unsigned char cancelled_state{2U};
    std::array<unsigned char, record_size> record{};
    std::ifstream input{path, std::ios::binary};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    input.read(reinterpret_cast<char *>(record.data()),
               static_cast<std::streamsize>(record.size()));
    if (!input || input.peek() != std::char_traits<char>::eof() || record[0] != 'O' ||
        record[1] != 'A' || record[2] != 'P' || record[3] != 'R' || record[4] != 3U ||
        record[state_offset] != cancelled_state || record[owner_offset] != 0U ||
        !record_checksum_matches(record)) {
        return false;
    }
    const unsigned char original_boot_byte{record[boot_identity_offset]};
    record[boot_identity_offset] ^= 1U;
    store_u64(record, recorded_monotonic_offset, 0U);
    store_u64(record, expiry_monotonic_offset, 1U);
    store_u64(record, recorded_wall_offset, 0U);
    store_u64(record, expiry_wall_offset, 1U);
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    record[75U] = static_cast<unsigned char>(checksum >> 24U);
    record[76U] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    record[77U] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    record[78U] = static_cast<unsigned char>(checksum & 0xffU);
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    output.write(reinterpret_cast<const char *>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    return output.good() && record_checksum_matches(record) &&
           record[boot_identity_offset] != original_boot_byte &&
           load_u64(record, recorded_monotonic_offset) == 0U &&
           load_u64(record, expiry_monotonic_offset) == 1U &&
           load_u64(record, recorded_wall_offset) == 0U &&
           load_u64(record, expiry_wall_offset) == 1U;
}

[[nodiscard]] auto force_zero_boot_identity(const std::filesystem::path &path) -> bool {
    return rewrite_v3_record(path, [](std::array<unsigned char, 79U> &record) {
        std::fill(record.begin() + 26, record.begin() + 42, 0U);
    });
}

[[nodiscard]] auto force_same_boot_terminal_expiry(const std::filesystem::path &path) -> bool {
    constexpr std::size_t record_size{79U};
    constexpr std::size_t state_offset{5U};
    constexpr std::size_t recorded_monotonic_offset{42U};
    constexpr std::size_t expiry_monotonic_offset{50U};
    constexpr std::size_t owner_offset{74U};
    constexpr unsigned char cancelled_state{2U};
    std::array<unsigned char, record_size> record{};
    std::ifstream input{path, std::ios::binary};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    input.read(reinterpret_cast<char *>(record.data()),
               static_cast<std::streamsize>(record.size()));
    if (!input || input.peek() != std::char_traits<char>::eof() || record[0] != 'O' ||
        record[1] != 'A' || record[2] != 'P' || record[3] != 'R' || record[4] != 3U ||
        record[state_offset] != cancelled_state || record[owner_offset] != 0U ||
        !record_checksum_matches(record)) {
        return false;
    }
    store_u64(record, recorded_monotonic_offset, 0U);
    store_u64(record, expiry_monotonic_offset, 1U);
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    record[75U] = static_cast<unsigned char>(checksum >> 24U);
    record[76U] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    record[77U] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    record[78U] = static_cast<unsigned char>(checksum & 0xffU);
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    output.write(reinterpret_cast<const char *>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    return output.good() && record_checksum_matches(record) &&
           load_u64(record, recorded_monotonic_offset) == 0U &&
           load_u64(record, expiry_monotonic_offset) == 1U;
}

[[nodiscard]] auto force_committed_child_start_mismatch(const std::filesystem::path &path,
                                                        const std::uint64_t replacement) -> bool {
    std::array<unsigned char, 107U> record{};
    std::ifstream input{path, std::ios::binary};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    input.read(reinterpret_cast<char *>(record.data()),
               static_cast<std::streamsize>(record.size()));
    if (!input || input.peek() != std::char_traits<char>::eof() || record[0] != 'O' ||
        record[1] != 'A' || record[2] != 'P' || record[3] != 'R' || record[4] != 3U ||
        record[5] != 3U || record[74] != 0U || replacement == 0U) {
        return false;
    }
    store_u64(record, 79U, replacement);
    std::uint32_t checksum{2'166'136'261U};
    for (std::size_t index{}; index < record.size() - 4U; ++index) {
        checksum ^= record[index];
        checksum *= 16'777'619U;
    }
    record[103U] = static_cast<unsigned char>(checksum >> 24U);
    record[104U] = static_cast<unsigned char>((checksum >> 16U) & 0xffU);
    record[105U] = static_cast<unsigned char>((checksum >> 8U) & 0xffU);
    record[106U] = static_cast<unsigned char>(checksum & 0xffU);
    std::ofstream output{path, std::ios::binary | std::ios::trunc};
    // INVARIANT: unsigned-char storage has no padding and is a byte-compatible stream buffer.
    output.write(reinterpret_cast<const char *>(record.data()),
                 static_cast<std::streamsize>(record.size()));
    return output.good();
}

[[nodiscard]] auto establish_test_clock_synchronization() -> bool {
    if (::unshare(CLONE_NEWNS) != 0 ||
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
        ::mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755") != 0 ||
        ::mkdir("/run/systemd", 0755) != 0 || ::mkdir("/run/systemd/timesync", 0755) != 0) {
        return false;
    }
    const int marker =
        ::open("/run/systemd/timesync/synchronized", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (marker < 0) {
        return false;
    }
    return ::close(marker) == 0;
}

[[nodiscard]] auto is_guest() -> bool {
    std::ifstream marker{"/etc/omarchy-privilege-lab-guest"};
    std::ifstream product{"/sys/class/dmi/id/product_name"};
    std::string marker_value;
    std::string product_value;
    return std::getline(marker, marker_value) && std::getline(product, product_value) &&
           marker_value == "omarchy-privilege-lab-v1" && product_value == "PrivilegeLab";
}

struct Cleanup final {
    std::filesystem::path path;
    explicit Cleanup(std::filesystem::path value) : path{std::move(value)} {}
    Cleanup(const Cleanup &) = delete;
    auto operator=(const Cleanup &) -> Cleanup & = delete;
    Cleanup(Cleanup &&) = delete;
    auto operator=(Cleanup &&) -> Cleanup & = delete;
    ~Cleanup() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

enum class CrashStage { prepared, committed, executed };

[[nodiscard]] auto crash_case(const std::filesystem::path &root, const privilege::RequestId &id,
                              const CrashStage stage) -> bool {
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        auto store = privilege::OutcomeStore::open(root);
        if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
            _exit(1);
        }
        if (stage != CrashStage::prepared &&
            !(*store)->commit(id, test_committed_child()).has_value()) {
            _exit(1);
        }
        if (stage == CrashStage::executed) {
            char program[] = "/usr/bin/true";
            char name[] = "true";
            char *const arguments[] = {name, nullptr};
            char *const environment[] = {nullptr};
            (void)::execve(program, arguments, environment);
            _exit(1);
        }
        _exit(0);
    }
    int status{};
    if (::waitpid(child, &status, 0) != child || status != 0) {
        return false;
    }
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value()) {
        return false;
    }
    const auto result = (*store)->query(id);
    const auto settlement = (*store)->settle_for_lifecycle();
    const auto after_settlement = (*store)->query(id);
    if (!result.has_value() || !after_settlement.has_value()) {
        return false;
    }
    return stage == CrashStage::prepared
               ? std::holds_alternative<privilege::Unknown>(result->outcome) &&
                     !settlement.has_value()
               : std::holds_alternative<privilege::Committed>(result->outcome) &&
                     !settlement.has_value() &&
                     std::holds_alternative<privilege::Unknown>(after_settlement->outcome);
}

[[noreturn]] auto active_store_worker(const std::filesystem::path &root,
                                      const privilege::RequestId &id, const int release,
                                      const int ready) -> void {
    (void)::close(marker_descriptor);
    auto store = privilege::OutcomeStore::open(root);
    const char outcome = store.has_value() && (*store)->record_prepared(id).has_value() ? 'R' : 'F';
    if (::write(ready, &outcome, 1U) != 1) {
        _exit(1);
    }
    char stop{};
    _exit(::read(release, &stop, 1U) == 1 && stop == 'Q' ? 0 : 1);
}

[[noreturn]] auto duplicate_store_worker(const std::filesystem::path &root,
                                         const privilege::RequestId &) -> void {
    (void)::close(marker_descriptor);
    auto store = privilege::OutcomeStore::open(root);
    const bool refused = !store.has_value() && store.error() == privilege::Error::unavailable;
    _exit(refused ? 0 : 1);
}

[[nodiscard]] auto exits_successfully(const privilege::ProcessId child) -> bool {
    int status{};
    return child > 0 && ::waitpid(child, &status, 0) == child && status == 0;
}

[[nodiscard]] auto is_unknown(const privilege::Result<privilege::ExecutionResult> &result) -> bool {
    return result.has_value() && std::holds_alternative<privilege::Unknown>(result->outcome);
}

[[nodiscard]] auto concurrent_stores_case(const std::filesystem::path &root) -> bool {
    std::array<int, 2> release{};
    std::array<int, 2> ready{};
    if (::pipe2(release.data(), O_CLOEXEC) != 0 || ::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const auto active_id = request(10U);
    const auto second_id = request(11U);
    const auto active = ::fork();
    if (active == 0) {
        (void)::close(release[1]);
        (void)::close(ready[0]);
        active_store_worker(root, active_id, release[0], ready[1]);
    }
    (void)::close(release[0]);
    (void)::close(ready[1]);
    if (active < 0) {
        (void)::close(release[1]);
        (void)::close(ready[0]);
        return false;
    }
    char active_ready{};
    if (::read(ready[0], &active_ready, 1U) != 1 || active_ready != 'R') {
        (void)::close(release[1]);
        (void)::close(ready[0]);
        (void)::waitpid(active, nullptr, 0);
        return false;
    }
    (void)::close(ready[0]);
    auto observer = privilege::OutcomeStore::open(root);
    const bool exclusively_locked =
        !observer.has_value() && observer.error() == privilege::Error::unavailable;
    const auto duplicate = ::fork();
    if (duplicate == 0) {
        (void)::close(release[1]);
        duplicate_store_worker(root, active_id);
    }
    const bool duplicate_refused = exits_successfully(duplicate);
    const char stop{'Q'};
    const bool released = ::write(release[1], &stop, 1U) == 1;
    (void)::close(release[1]);
    const bool active_exited = exits_successfully(active);
    if (!exclusively_locked || !duplicate_refused || !released || !active_exited) {
        return false;
    }
    auto successor = privilege::OutcomeStore::open(root);
    if (!successor.has_value() || !(*successor)->record_prepared(second_id).has_value()) {
        return false;
    }
    const auto active_status = (*successor)->query(active_id);
    const auto second_status = (*successor)->query(second_id);
    return is_unknown(active_status) && is_unknown(second_status);
}

[[nodiscard]] auto race_case(const std::filesystem::path &root, const privilege::RequestId &id)
    -> bool {
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        return false;
    }
    std::barrier start{3};
    privilege::Result<privilege::ExecutionResult> committed{};
    privilege::Result<privilege::ExecutionResult> cancelled{};
    std::thread commit_thread{[&] {
        start.arrive_and_wait();
        committed = (*store)->commit(id, test_committed_child());
    }};
    std::thread cancel_thread{[&] {
        start.arrive_and_wait();
        cancelled = (*store)->cancel(id);
    }};
    start.arrive_and_wait();
    commit_thread.join();
    cancel_thread.join();
    const auto result = (*store)->query(id);
    if (!result.has_value() || !cancelled.has_value()) {
        return false;
    }
    if (std::holds_alternative<privilege::NotStarted>(result->outcome)) {
        return !committed.has_value() &&
               std::holds_alternative<privilege::NotStarted>(cancelled->outcome);
    }
    return committed.has_value() && std::holds_alternative<privilege::Committed>(result->outcome) &&
           std::holds_alternative<privilege::Committed>(cancelled->outcome);
}

[[nodiscard]] auto corruption_case(const std::filesystem::path &root,
                                   const privilege::RequestId &id) -> bool {
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        return false;
    }
    const std::filesystem::path record = root / ("o-06" + std::string(30U, '0'));
    {
        std::ofstream corrupted{record, std::ios::trunc};
        corrupted << "corrupt";
    }
    const auto corrupt = (*store)->query(id);
    const bool refused = !(*store)->commit(id, test_committed_child()).has_value();
    std::filesystem::remove(record);
    const auto missing = (*store)->query(id);
    return corrupt.has_value() && missing.has_value() && refused &&
           std::holds_alternative<privilege::Unknown>(corrupt->outcome) &&
           std::holds_alternative<privilege::Unknown>(missing->outcome);
}

[[noreturn]] auto inherited_publication_reader(privilege::OutcomeStore &inherited,
                                               const std::filesystem::path &root,
                                               const privilege::RequestId &id, const int command,
                                               const int report) -> void {
    (void)::close(marker_descriptor);
    char begin{};
    if (::read(command, &begin, 1U) != 1 || begin != 'Q') {
        _exit(2);
    }
    const auto inherited_result = inherited.query(id);
    const auto public_result = privilege::query_outcome(id);
    const auto fresh = privilege::OutcomeStore::open(root);
    const bool inherited_refused =
        !inherited_result.has_value() && inherited_result.error() == privilege::Error::denied &&
        public_result.has_value() &&
        std::holds_alternative<privilege::Committed>(public_result->outcome);
    const bool fresh_refused = !fresh.has_value() && fresh.error() == privilege::Error::unavailable;
    const char answer = inherited_refused && fresh_refused ? 'Y' : 'N';
    _exit(::write(report, &answer, 1U) == 1 ? 0 : 3);
}

[[noreturn]] auto publication_owner(const std::filesystem::path &root,
                                    const privilege::RequestId &id,
                                    const std::array<int, 2> command,
                                    const std::array<int, 2> report) -> void {
    (void)::close(marker_descriptor);
    (void)::close(command[1]);
    (void)::close(report[0]);
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        _exit(4);
    }
    const auto reader = ::fork();
    if (reader == 0) {
        inherited_publication_reader(**store, root, id, command[0], report[1]);
    }
    (void)::close(command[0]);
    (void)::close(report[1]);
    if (reader < 0) {
        _exit(5);
    }
    constexpr int linux_sigstop{19};
    if (::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0 ||
        ::syscall(SYS_kill, ::getpid(), linux_sigstop) != 0) {
        _exit(6);
    }
    const auto committed = (*store)->commit(id, test_committed_child());
    int status{};
    const bool reader_exited = ::waitpid(reader, &status, 0) == reader && status == 0;
    _exit(committed.has_value() && reader_exited ? 0 : 7);
}

[[nodiscard]] auto ptrace_stopped(const int status) -> bool {
    // INVARIANT: Linux wait status is a bitfield; unsigned conversion preserves
    // its bits.
    const auto raw = static_cast<unsigned int>(status);
    return (raw & 0xffU) == 0x7fU;
}

[[nodiscard]] auto ptrace_signal(const int status) -> unsigned int {
    // INVARIANT: Linux wait status is a bitfield; unsigned conversion preserves
    // its bits.
    const auto raw = static_cast<unsigned int>(status);
    return (raw >> 8U) & 0xffU;
}

[[nodiscard]] auto stop_after_rename_before_dirsync(const privilege::ProcessId owner) -> bool {
    int status{};
    if (::waitpid(owner, &status, 0) != owner || !ptrace_stopped(status)) {
        return false;
    }
    constexpr unsigned long options{PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL};
    if (::ptrace(PTRACE_SETOPTIONS, owner, nullptr, options) != 0) {
        return false;
    }
    bool entering{true};
    bool renamed{};
    for (int step{}; step < 20000; ++step) {
        if (::ptrace(PTRACE_SYSCALL, owner, nullptr, nullptr) != 0 ||
            ::waitpid(owner, &status, 0) != owner || !ptrace_stopped(status)) {
            return false;
        }
        constexpr unsigned int linux_sigtrap{5U};
        if (ptrace_signal(status) != (linux_sigtrap | 0x80U)) {
            return false;
        }
        user_regs_struct registers{};
        if (::ptrace(PTRACE_GETREGS, owner, nullptr, &registers) != 0) {
            return false;
        }
        if (entering && renamed && registers.orig_rax == SYS_fsync) {
            return true;
        }
        if (!entering && registers.orig_rax == SYS_renameat2 && registers.rax == 0U) {
            renamed = true;
        }
        entering = !entering;
    }
    return false;
}

[[nodiscard]] auto resume_traced_owner(const privilege::ProcessId owner) -> bool {
    for (int step{}; step < 16; ++step) {
        if (::ptrace(PTRACE_CONT, owner, nullptr, nullptr) != 0) {
            return false;
        }
        int status{};
        if (::waitpid(owner, &status, 0) != owner) {
            return false;
        }
        if (status == 0) {
            return true;
        }
        if (!ptrace_stopped(status)) {
            return false;
        }
    }
    return false;
}

[[nodiscard]] auto publication_case() -> bool {
    const std::filesystem::path parent{"/var/lib/omarchy-privilege"};
    const std::filesystem::path root = parent / "outcomes";
    if ((!std::filesystem::exists(parent) && ::mkdir(parent.c_str(), 0700) != 0) ||
        ::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{root};
    std::array<int, 2> command{};
    std::array<int, 2> report{};
    if (::pipe2(command.data(), O_CLOEXEC) != 0) {
        return false;
    }
    if (::pipe2(report.data(), O_CLOEXEC) != 0) {
        (void)::close(command[0]);
        (void)::close(command[1]);
        return false;
    }
    const auto id = request(7U);
    const auto owner = ::fork();
    if (owner == 0) {
        publication_owner(root, id, command, report);
    }
    (void)::close(command[0]);
    (void)::close(report[1]);
    if (owner < 0) {
        (void)::close(command[1]);
        (void)::close(report[0]);
        return false;
    }
    const bool paused = stop_after_rename_before_dirsync(owner);
    const char begin{'Q'};
    const bool ordered = paused && ::write(command[1], &begin, 1U) == 1;
    (void)::close(command[1]);
    pollfd event{.fd = report[0], .events = POLLIN, .revents = 0};
    char answer{};
    const bool reported =
        ordered && ::poll(&event, 1, 5000) == 1 && ::read(report[0], &answer, 1U) == 1;
    (void)::close(report[0]);
    const bool owner_exited = paused && reported && resume_traced_owner(owner);
    if (!owner_exited) {
        (void)::syscall(SYS_kill, owner, 9);
        (void)::waitpid(owner, nullptr, 0);
    }
    auto fresh = privilege::OutcomeStore::open(root);
    const auto durable = fresh.has_value() ? (*fresh)->query(id)
                                           : privilege::Result<privilege::ExecutionResult>{
                                                 std::unexpected{privilege::Error::unavailable}};
    if (fresh.has_value()) {
        fresh->reset();
    }
    const auto public_durable = privilege::query_outcome(id);
    return paused && reported && answer == 'Y' && owner_exited && durable.has_value() &&
           std::holds_alternative<privilege::Committed>(durable->outcome) &&
           public_durable.has_value() &&
           std::holds_alternative<privilege::Committed>(public_durable->outcome);
}

[[nodiscard]] auto inherited_methods_case(const std::filesystem::path &root) -> bool {
    auto store = privilege::OutcomeStore::open(root);
    const auto id = request(8U);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value()) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        const auto prepared = (*store)->record_prepared(request(9U));
        const auto committed = (*store)->commit(id, test_committed_child());
        const auto cancelled = (*store)->cancel(id);
        const auto finished = (*store)->finish(id, privilege::Exited{.status = 0});
        const auto queried = (*store)->query(id);
        const bool denied =
            !prepared.has_value() && prepared.error() == privilege::Error::denied &&
            !committed.has_value() && committed.error() == privilege::Error::denied &&
            !cancelled.has_value() && cancelled.error() == privilege::Error::denied &&
            !finished.has_value() && finished.error() == privilege::Error::denied &&
            !queried.has_value() && queried.error() == privilege::Error::denied;
        _exit(denied ? 0 : 1);
    }
    int status{};
    const bool child_denied = ::waitpid(child, &status, 0) == child && status == 0;
    const auto current = (*store)->query(id);
    return child_denied && current.has_value() &&
           std::holds_alternative<privilege::Unknown>(current->outcome);
}

[[nodiscard]] auto lifecycle(const std::filesystem::path &root) -> bool {
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value()) {
        return false;
    }
    const auto id = request(1U);
    const auto absent = (*store)->query(id);
    if (!absent.has_value() || !std::holds_alternative<privilege::Unknown>(absent->outcome)) {
        return false;
    }
    if (!(*store)->record_prepared(id).has_value()) {
        return false;
    }
    auto prepared = (*store)->query(id);
    if (!prepared.has_value() || !std::holds_alternative<privilege::Unknown>(prepared->outcome)) {
        return false;
    }
    const auto cancelled_id = request(12U);
    if (!(*store)->record_prepared(cancelled_id).has_value()) {
        return false;
    }
    const auto pending = (*store)->query(cancelled_id);
    const auto cancelled = (*store)->cancel(cancelled_id);
    const auto cancelled_status = (*store)->query(cancelled_id);
    if (!pending.has_value() || !cancelled.has_value() || !cancelled_status.has_value() ||
        !std::holds_alternative<privilege::Unknown>(pending->outcome) ||
        !std::holds_alternative<privilege::NotStarted>(cancelled->outcome) ||
        !std::holds_alternative<privilege::NotStarted>(cancelled_status->outcome)) {
        return false;
    }
    auto committed = (*store)->commit(id, test_committed_child());
    if (!committed.has_value() ||
        !std::holds_alternative<privilege::Committed>(committed->outcome)) {
        return false;
    }
    auto cancellation = (*store)->cancel(id);
    if (!cancellation.has_value() ||
        std::holds_alternative<privilege::NotStarted>(cancellation->outcome)) {
        return false;
    }
    auto durable = (*store)->query(id);
    if (!durable.has_value() || std::holds_alternative<privilege::NotStarted>(durable->outcome)) {
        return false;
    }
    auto finished = (*store)->finish(id, privilege::Exited{.status = 17});
    if (!finished.has_value()) {
        return false;
    }
    const auto *const terminal = std::get_if<privilege::Finished>(&finished->outcome);
    if (terminal == nullptr) {
        return false;
    }
    const auto *const exit = std::get_if<privilege::Exited>(&terminal->termination());
    if (exit == nullptr || exit->status != 17) {
        return false;
    }
    store->reset();
    auto again = privilege::OutcomeStore::open(root);
    auto result = again.has_value() ? (*again)->query(id)
                                    : privilege::Result<privilege::ExecutionResult>{
                                          std::unexpected{privilege::Error::unavailable}};
    const bool persisted =
        result.has_value() && std::holds_alternative<privilege::Finished>(result->outcome);
    if (again.has_value()) {
        again->reset();
    }
    return persisted;
}

[[nodiscard]] auto owner_persistence_case(const std::filesystem::path &root) -> bool {
    auto store = privilege::OutcomeStore::open(root);
    if (!store.has_value()) {
        return false;
    }
    const auto committed_id = request(22U);
    if (!(*store)->record_prepared(committed_id).has_value() ||
        !(*store)->commit(committed_id, test_committed_child()).has_value() ||
        !(*store)->finish(committed_id, privilege::Exited{.status = 0}).has_value()) {
        return false;
    }
    const auto finished_owner = (*store)->request_owner(committed_id);
    const auto finished_owner_and_outcome = (*store)->read_owner_and_outcome(committed_id);
    const auto cancelled_id = request(23U);
    if (!(*store)->record_prepared(cancelled_id).has_value() ||
        !(*store)->cancel(cancelled_id).has_value()) {
        return false;
    }
    const auto cancelled_owner = (*store)->request_owner(cancelled_id);
    const auto cancelled_owner_and_outcome = (*store)->read_owner_and_outcome(cancelled_id);
    const auto old_id = request(25U);
    const auto old_record = old_v2_record(old_id);
    const std::filesystem::path old_path = root / outcome_file_name(old_id);
    const int old_file = ::open(old_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (old_file < 0) {
        return false;
    }
    const bool old_written = ::write(old_file, old_record.data(), old_record.size()) ==
                             static_cast<ssize_t>(old_record.size());
    const bool old_closed = ::close(old_file) == 0;
    const auto old_outcome = (*store)->query(old_id);
    const auto old_owner = (*store)->request_owner(old_id);
    const auto old_owner_and_outcome = (*store)->read_owner_and_outcome(old_id);
    store->reset();
    auto reopened = privilege::OutcomeStore::open(root);
    const bool legacy_refused =
        !reopened.has_value() && reopened.error() == privilege::Error::unknown_execution_outcome;
    std::error_code remove_error;
    std::filesystem::remove(old_path, remove_error);
    return finished_owner.has_value() && !finished_owner->has_value() &&
           finished_owner_and_outcome.has_value() && !finished_owner_and_outcome->has_value() &&
           cancelled_owner.has_value() && !cancelled_owner->has_value() && old_written &&
           old_closed && old_outcome.has_value() &&
           std::holds_alternative<privilege::Unknown>(old_outcome->outcome) &&
           old_owner.has_value() && !old_owner->has_value() && legacy_refused && !remove_error &&
           old_owner_and_outcome.has_value() && !old_owner_and_outcome->has_value() &&
           cancelled_owner_and_outcome.has_value() && !cancelled_owner_and_outcome->has_value();
}

[[nodiscard]] auto retention_case(const std::filesystem::path &root) -> bool {
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 1U,
        .retention = std::chrono::hours{24 * 30},
        .verified_boot_identity = std::nullopt,
    };
    const std::filesystem::path retained_root = root / "retained";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    const auto first = request(26U);
    const auto second = request(27U);
    if (!store.has_value() || !(*store)->record_prepared(first).has_value()) {
        std::cerr << "retention_stage initial_record failed\n";
        return false;
    }
    if (force_same_boot_terminal_expiry(retained_root / outcome_file_name(first)) ||
        !(*store)->cancel(first).has_value()) {
        std::cerr << "retention_stage fixture_layout failed\n";
        return false;
    }
    store->reset();
    auto restarted = privilege::OutcomeStore::open(retained_root, policy);
    if (!restarted.has_value()) {
        std::cerr << "retention_stage initial_reopen failed\n";
        return false;
    }
    // open() has already scanned the one retained record. A second scan from record_prepared()
    // must still observe it and refuse another reservation at the one-record capacity.
    const auto full = (*restarted)->record_prepared(second);
    if (full.has_value() || full.error() != privilege::Error::unavailable) {
        std::cerr << "retention_stage preexpiry_capacity failed\n";
        return false;
    }
    restarted->reset();
    if (!force_same_boot_terminal_expiry(retained_root / outcome_file_name(first))) {
        std::cerr << "retention_stage expired_fixture failed\n";
        return false;
    }
    auto expired_store = privilege::OutcomeStore::open(retained_root, policy);
    if (!expired_store.has_value() || !(*expired_store)->record_prepared(second).has_value()) {
        std::cerr << "retention_stage expired_reclaim failed\n";
        return false;
    }
    const auto expired = (*expired_store)->query(first);
    const auto outcome = (*expired_store)->query(second);
    const bool passed = nobackup && expired.has_value() && outcome.has_value() &&
                        std::holds_alternative<privilege::Unknown>(expired->outcome) &&
                        std::holds_alternative<privilege::Unknown>(outcome->outcome);
    if (!passed) {
        std::cerr << "retention_stage post_reclaim_status failed\n";
    }
    return passed;
}

// This fails if lifecycle proof opens through OutcomeStore::open(), which prunes expired
// terminal evidence before the proof can audit it.
[[nodiscard]] auto
lifecycle_audit_preserves_expired_terminal_evidence(const std::filesystem::path &root) -> bool {
    const std::filesystem::path audit_root = root / "lifecycle-audit";
    if (::mkdir(audit_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{audit_root};
    std::ofstream const nobackup{audit_root / ".nobackup"};
    const auto id = request(46U);
    auto store = privilege::OutcomeStore::open(audit_root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value() ||
        !(*store)->cancel(id).has_value()) {
        return false;
    }
    store->reset();
    const std::filesystem::path record = audit_root / outcome_file_name(id);
    if (!force_same_boot_terminal_expiry(record)) {
        return false;
    }
    const auto audited = privilege::OutcomeStore::open_audit_for_lifecycle(audit_root);
    const auto identity = audited.has_value()
                              ? (*audited)->lifecycle_lock_identity()
                              : privilege::Result<privilege::OutcomeStoreLockIdentity>{
                                    std::unexpected{audited.error()}};
    const auto settlement = audited.has_value()
                                ? (*audited)->validate_terminal_for_lifecycle()
                                : privilege::Result<privilege::LifecycleOutcomeSettlement>{
                                      std::unexpected{audited.error()}};
    return nobackup && audited.has_value() && identity.has_value() && identity->device != 0U &&
           identity->inode != 0U && settlement.has_value() &&
           settlement->active_committed_jobs == 0U && std::filesystem::exists(record);
}

// Fresh-boot establishment treats any record under the current boot as proof that privileged
// work already ran, and a record under another boot as history.
[[nodiscard]] auto lifecycle_counts_only_current_boot_records(const std::filesystem::path &root)
    -> bool {
    const std::filesystem::path count_root = root / "lifecycle-boot-count";
    if (::mkdir(count_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{count_root};
    std::ofstream const nobackup{count_root / ".nobackup"};
    const auto id = request(47U);
    auto store = privilege::OutcomeStore::open(count_root);
    if (!store.has_value()) {
        return false;
    }
    const auto empty = (*store)->count_current_boot_records_for_lifecycle();
    if (!(*store)->record_prepared(id).has_value() || !(*store)->cancel(id).has_value()) {
        return false;
    }
    const auto current = (*store)->count_current_boot_records_for_lifecycle();
    store->reset();
    if (!force_cross_boot_terminal_expiry(count_root / outcome_file_name(id))) {
        return false;
    }
    const auto audited = privilege::OutcomeStore::open_audit_for_lifecycle(count_root);
    const auto historical = audited.has_value()
                                ? (*audited)->count_current_boot_records_for_lifecycle()
                                : privilege::Result<std::size_t>{std::unexpected{audited.error()}};
    return nobackup && empty.has_value() && *empty == 0U && current.has_value() && *current == 1U &&
           historical.has_value() && *historical == 0U;
}

[[nodiscard]] auto committed_child_retention_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "committed-retained";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 1U,
        .retention = std::chrono::milliseconds{1},
        .verified_boot_identity = std::nullopt,
    };
    std::array<int, 2> release{};
    if (::pipe2(release.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(release[0]);
        (void)::close(release[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        (void)::close(release[1]);
        char stop{};
        _exit(::read(release[0], &stop, 1U) == 1 && stop == 'Q' ? 0 : 1);
    }
    (void)::close(release[0]);
    const auto start = observed_start_identity(static_cast<privilege::ProcessId>(child));
    const privilege::ProcessIdentity held_child{
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(child),
        .start_identity = start.value_or(0U),
    };
    const auto committed_id = request(34U);
    const auto next_id = request(35U);
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    if (!start.has_value() || !store.has_value() ||
        !(*store)->record_prepared(committed_id).has_value() ||
        !(*store)->commit(committed_id, held_child).has_value()) {
        const char stop{'Q'};
        (void)::write(release[1], &stop, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return false;
    }
    store->reset();
    std::this_thread::sleep_for(std::chrono::milliseconds{5});
    auto live_restart = privilege::OutcomeStore::open(retained_root, policy);
    const auto reopened_committed =
        live_restart.has_value()
            ? (*live_restart)->query(committed_id)
            : privilege::Result<privilege::ExecutionResult>{std::unexpected{live_restart.error()}};
    const auto live_full = live_restart.has_value()
                               ? (*live_restart)->record_prepared(next_id)
                               : privilege::Result<void>{std::unexpected{live_restart.error()}};
    if (live_restart.has_value()) {
        live_restart->reset();
    }
    const char stop{'Q'};
    const bool released = ::write(release[1], &stop, 1U) == 1;
    (void)::close(release[1]);
    const bool child_exited = exits_successfully(static_cast<privilege::ProcessId>(child));
    auto dead_restart = privilege::OutcomeStore::open(retained_root, policy);
    const auto reclaimed = dead_restart.has_value()
                               ? (*dead_restart)->record_prepared(next_id)
                               : privilege::Result<void>{std::unexpected{dead_restart.error()}};
    return nobackup && reopened_committed.has_value() &&
           std::holds_alternative<privilege::Committed>(reopened_committed->outcome) &&
           !live_full.has_value() && live_full.error() == privilege::Error::unavailable &&
           released && child_exited && reclaimed.has_value();
}

[[nodiscard]] auto pid_reuse_retention_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "pid-reuse-retained";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 1U,
        .retention = std::chrono::milliseconds{1},
        .verified_boot_identity = std::nullopt,
    };
    std::array<int, 2> release{};
    if (::pipe2(release.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(release[0]);
        (void)::close(release[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        (void)::close(release[1]);
        char stop{};
        _exit(::read(release[0], &stop, 1U) == 1 && stop == 'Q' ? 0 : 1);
    }
    (void)::close(release[0]);
    const auto start = observed_start_identity(static_cast<privilege::ProcessId>(child));
    if (!start.has_value() ||
        *start == std::numeric_limits<privilege::ProcessStartIdentity>::max()) {
        const char stop{'Q'};
        (void)::write(release[1], &stop, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return false;
    }
    const privilege::ProcessIdentity held_child{
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(child),
        .start_identity = *start,
    };
    const auto committed_id = request(36U);
    const auto next_id = request(37U);
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    if (!store.has_value() || !(*store)->record_prepared(committed_id).has_value() ||
        !(*store)->commit(committed_id, held_child).has_value()) {
        const char stop{'Q'};
        (void)::write(release[1], &stop, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return false;
    }
    store->reset();
    if (!force_committed_child_start_mismatch(retained_root / outcome_file_name(committed_id),
                                              *start + 1U)) {
        const char stop{'Q'};
        (void)::write(release[1], &stop, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{5});
    auto restarted = privilege::OutcomeStore::open(retained_root, policy);
    const auto reclaimed = restarted.has_value()
                               ? (*restarted)->record_prepared(next_id)
                               : privilege::Result<void>{std::unexpected{restarted.error()}};
    if (restarted.has_value()) {
        restarted->reset();
    }
    const char stop{'Q'};
    const bool released = ::write(release[1], &stop, 1U) == 1;
    (void)::close(release[1]);
    return nobackup && reclaimed.has_value() && released &&
           exits_successfully(static_cast<privilege::ProcessId>(child));
}

[[nodiscard]] auto admission_is_full(const std::filesystem::path &root,
                                     const privilege::OutcomeRetentionPolicy &policy,
                                     const privilege::RequestId &next_id) -> bool {
    auto restarted = privilege::OutcomeStore::open(root, policy);
    if (!restarted.has_value()) {
        return false;
    }
    const auto full = (*restarted)->record_prepared(next_id);
    return !full.has_value() && full.error() == privilege::Error::unavailable;
}

[[noreturn]] auto hidden_proc_verifier(const std::filesystem::path &root,
                                       const privilege::OutcomeRetentionPolicy &policy,
                                       const privilege::RequestId &next_id) -> void {
    const bool isolated =
        ::unshare(CLONE_NEWNS) == 0 &&
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0 &&
        ::mount("tmpfs", "/proc", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0555") == 0;
    _exit(isolated && admission_is_full(root, policy, next_id) ? 0 : 1);
}

[[noreturn]] auto pid_namespace_verifier(const std::filesystem::path &root,
                                         const privilege::OutcomeRetentionPolicy &policy,
                                         const privilege::RequestId &next_id) -> void {
    if (::unshare(CLONE_NEWPID) != 0) {
        _exit(1);
    }
    const auto child = ::fork();
    if (child < 0) {
        _exit(1);
    }
    if (child > 0) {
        _exit(exits_successfully(static_cast<privilege::ProcessId>(child)) ? 0 : 1);
    }
    _exit(admission_is_full(root, policy, next_id) ? 0 : 1);
}

[[nodiscard]] auto missing_proc_retention_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "missing-proc-retained";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const auto boot = privilege::OutcomeStore::capture_boot_identity();
    if (!boot.has_value()) {
        return false;
    }
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 1U,
        .retention = std::chrono::milliseconds{1},
        .verified_boot_identity = *boot,
    };
    std::array<int, 2> release{};
    if (::pipe2(release.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(release[0]);
        (void)::close(release[1]);
        return false;
    }
    if (child == 0) {
        (void)::close(marker_descriptor);
        (void)::close(release[1]);
        char stop{};
        _exit(::read(release[0], &stop, 1U) == 1 && stop == 'Q' ? 0 : 1);
    }
    (void)::close(release[0]);
    const auto start = observed_start_identity(static_cast<privilege::ProcessId>(child));
    const privilege::ProcessIdentity held_child{
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(child),
        .start_identity = start.value_or(0U),
    };
    const auto committed_id = request(38U);
    const auto next_id = request(39U);
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    if (!start.has_value() || !store.has_value() ||
        !(*store)->record_prepared(committed_id).has_value() ||
        !(*store)->commit(committed_id, held_child).has_value()) {
        const char stop{'Q'};
        (void)::write(release[1], &stop, 1U);
        (void)::close(release[1]);
        (void)::waitpid(child, nullptr, 0);
        return false;
    }
    store->reset();
    std::this_thread::sleep_for(std::chrono::milliseconds{5});
    const auto verifier = ::fork();
    if (verifier == 0) {
        (void)::close(marker_descriptor);
        (void)::close(release[1]);
        hidden_proc_verifier(retained_root, policy, next_id);
    }
    const bool verifier_exited = exits_successfully(static_cast<privilege::ProcessId>(verifier));
    const auto namespace_verifier_process = ::fork();
    if (namespace_verifier_process == 0) {
        (void)::close(marker_descriptor);
        (void)::close(release[1]);
        pid_namespace_verifier(retained_root, policy, next_id);
    }
    const bool pid_namespace_verifier_exited =
        exits_successfully(static_cast<privilege::ProcessId>(namespace_verifier_process));
    const char stop{'Q'};
    const bool released = ::write(release[1], &stop, 1U) == 1;
    (void)::close(release[1]);
    return nobackup && verifier_exited && pid_namespace_verifier_exited && released &&
           exits_successfully(static_cast<privilege::ProcessId>(child));
}

[[nodiscard]] auto cross_boot_clock_uncertainty_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "cross-boot-retained";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 1U,
        .retention = std::chrono::milliseconds{1},
        .verified_boot_identity = std::nullopt,
    };
    const auto first = request(28U);
    const auto second = request(29U);
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    if (!store.has_value() || !(*store)->record_prepared(first).has_value() ||
        !(*store)->cancel(first).has_value()) {
        return false;
    }
    store->reset();
    if (!force_cross_boot_backward_clock(retained_root / outcome_file_name(first))) {
        return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{5});
    auto restarted = privilege::OutcomeStore::open(retained_root, policy);
    if (!restarted.has_value()) {
        return false;
    }
    const auto retained = (*restarted)->query(first);
    const auto full = (*restarted)->record_prepared(second);
    return nobackup && retained.has_value() &&
           std::holds_alternative<privilege::NotStarted>(retained->outcome) && !full.has_value() &&
           full.error() == privilege::Error::unavailable;
}

[[nodiscard]] auto zero_boot_identity_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "zero-boot";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const auto id = request(30U);
    auto store = privilege::OutcomeStore::open(retained_root);
    if (!store.has_value() || !(*store)->record_prepared(id).has_value() ||
        !(*store)->cancel(id).has_value()) {
        return false;
    }
    store->reset();
    if (!force_zero_boot_identity(retained_root / outcome_file_name(id))) {
        return false;
    }
    const auto reopened = privilege::OutcomeStore::open(retained_root);
    return nobackup && !reopened.has_value() &&
           reopened.error() == privilege::Error::unknown_execution_outcome;
}

[[nodiscard]] auto cross_boot_rollback_case(const std::filesystem::path &root) -> bool {
    const std::filesystem::path retained_root = root / "cross-boot-rollback";
    if (::mkdir(retained_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{retained_root};
    std::ofstream const nobackup{retained_root / ".nobackup"};
    const privilege::OutcomeRetentionPolicy policy{
        .maximum_records = 2U,
        .retention = std::chrono::hours{24 * 30},
        .verified_boot_identity = std::nullopt,
    };
    const auto first = request(31U);
    const auto second = request(32U);
    const auto third = request(33U);
    auto store = privilege::OutcomeStore::open(retained_root, policy);
    if (!store.has_value() || !(*store)->record_prepared(first).has_value() ||
        !(*store)->cancel(first).has_value() || !(*store)->record_prepared(second).has_value() ||
        !(*store)->cancel(second).has_value()) {
        return false;
    }
    store->reset();
    // Long retention keeps both records through setup. The fixture then makes the first
    // cross-boot terminal record expired and the second record's wall time implausibly future.
    // The global latest-wall guard must retain both while the current wall time is untrusted.
    if (!force_cross_boot_terminal_expiry(retained_root / outcome_file_name(first)) ||
        !force_cross_boot_backward_clock(retained_root / outcome_file_name(second))) {
        return false;
    }
    if (!establish_test_clock_synchronization()) {
        return false;
    }
    auto restarted = privilege::OutcomeStore::open(retained_root, policy);
    if (!restarted.has_value()) {
        return false;
    }
    const auto first_outcome = (*restarted)->query(first);
    const auto second_outcome = (*restarted)->query(second);
    const auto full = (*restarted)->record_prepared(third);
    const std::filesystem::path control_root = root / "cross-boot-rollback-control";
    if (::mkdir(control_root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup control_cleanup{control_root};
    std::ofstream const control_nobackup{control_root / ".nobackup"};
    const privilege::OutcomeRetentionPolicy control_policy{
        .maximum_records = 1U,
        .retention = std::chrono::hours{24 * 30},
        .verified_boot_identity = std::nullopt,
    };
    const auto control_first = request(40U);
    const auto control_second = request(41U);
    auto control_store = privilege::OutcomeStore::open(control_root, control_policy);
    if (!control_store.has_value() ||
        !(*control_store)->record_prepared(control_first).has_value() ||
        !(*control_store)->cancel(control_first).has_value()) {
        return false;
    }
    control_store->reset();
    if (!force_cross_boot_terminal_expiry(control_root / outcome_file_name(control_first))) {
        return false;
    }
    auto control_restarted = privilege::OutcomeStore::open(control_root, control_policy);
    if (!control_restarted.has_value()) {
        return false;
    }
    const auto reclaimed = (*control_restarted)->record_prepared(control_second);
    const auto control_first_outcome = (*control_restarted)->query(control_first);
    return nobackup && control_nobackup && first_outcome.has_value() &&
           second_outcome.has_value() &&
           std::holds_alternative<privilege::NotStarted>(first_outcome->outcome) &&
           std::holds_alternative<privilege::NotStarted>(second_outcome->outcome) &&
           !full.has_value() && full.error() == privilege::Error::unavailable &&
           reclaimed.has_value() && control_first_outcome.has_value() &&
           std::holds_alternative<privilege::Unknown>(control_first_outcome->outcome);
}

[[nodiscard]] auto test_guest_store() -> bool {
    if (::geteuid() != 0 || !is_guest()) {
        return false;
    }
    const std::filesystem::path parent{"/var/lib/omarchy-privilege-lab"};
    if (::mkdir(parent.c_str(), 0700) != 0 && !std::filesystem::is_directory(parent)) {
        return false;
    }
    const std::filesystem::path root =
        parent / ("outcomes-" + std::to_string(::getpid()) + "-" +
                  std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (::mkdir(root.c_str(), 0700) != 0) {
        return false;
    }
    const Cleanup cleanup{root};
    std::ofstream const nobackup{root / ".nobackup"};
    const auto require = [](const bool passed, const std::string_view stage) -> bool {
        if (!passed) {
            std::cerr << "outcome_stage " << stage << " failed\n";
        }
        return passed;
    };
    if (!require(static_cast<bool>(nobackup), "nobackup") ||
        !require(lifecycle(root), "lifecycle") ||
        !require(owner_persistence_case(root), "owner_persistence") ||
        !require(publication_case(), "publication") ||
        !require(inherited_methods_case(root), "inherited_methods") ||
        !require(concurrent_stores_case(root), "concurrent_stores") ||
        !require(retention_case(root), "retention") ||
        !require(lifecycle_audit_preserves_expired_terminal_evidence(root), "lifecycle_audit") ||
        !require(lifecycle_counts_only_current_boot_records(root), "lifecycle_boot_count") ||
        !require(committed_child_retention_case(root), "committed_child_retention") ||
        !require(pid_reuse_retention_case(root), "pid_reuse_retention") ||
        !require(missing_proc_retention_case(root), "missing_proc_retention") ||
        !require(cross_boot_clock_uncertainty_case(root), "cross_boot_clock_uncertainty") ||
        !require(zero_boot_identity_case(root), "zero_boot_identity") ||
        !require(cross_boot_rollback_case(root), "cross_boot_rollback")) {
        return false;
    }
    emit("committed_result_never_becomes_not_started");
    // Each crash leaves unresolved evidence that would block another case's settlement.
    if (!crash_case(root / "crash-prepared", request(2U), CrashStage::prepared)) {
        return false;
    }
    emit("crash_before_commit_is_unknown");
    if (!crash_case(root / "crash-committed", request(3U), CrashStage::committed)) {
        return false;
    }
    emit("crash_after_commit_remains_committed");
    if (!crash_case(root / "crash-executed", request(4U), CrashStage::executed)) {
        return false;
    }
    emit("exec_before_response_remains_committed");
    if (!race_case(root / "cancel-commit-race", request(5U))) {
        return false;
    }
    emit("cancel_commit_race_linearized");
    if (!corruption_case(root / "corruption", request(6U))) {
        return false;
    }
    emit("missing_or_corrupt_outcome_is_unknown");
    return true;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc == 2 && std::string_view{argv[1]} == "marker-probe" && marker_probe_enabled()) {
        return marker_probe();
    }
    if (argc == 2 && std::string_view{argv[1]} == "--guest") {
        if (::geteuid() != 0 || !is_guest() || !activate_marker_channel(0) || !test_guest_store() ||
            marker_write_failed()) {
            std::cerr << "guest outcome persistence failed\n";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
    if (argc != 1) {
        return EXIT_FAILURE;
    }
    const auto unavailable = privilege::OutcomeStore::open("/tmp/outcomes-test-untrusted");
    if (unavailable.has_value()) {
        std::cerr << "unprivileged caller opened root outcome store\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
