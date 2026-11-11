#include "invocation_inspect.hpp"
#include "launcher.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

constexpr privilege::UserId managed_uid{1000U};

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto parses_one_canonical_path() -> bool {
    constexpr std::array<std::string_view, 1U> arguments{"/usr/bin/true"};
    const auto parsed = privilege::parse_invocation_inspection_arguments(arguments);
    return parsed.has_value() && parsed->executable_path == "/usr/bin/true";
}

[[nodiscard]] auto refuses_bad_argument_shapes() -> bool {
    constexpr std::array<std::string_view, 0U> empty{};
    constexpr std::array<std::string_view, 2U> extra{"/usr/bin/true", "extra"};
    constexpr std::array<std::string_view, 1U> relative{"usr/bin/true"};
    constexpr std::array<std::string_view, 1U> unsafe{"/usr/bin/../bin/true"};
    constexpr std::array<std::string_view, 1U> trailing{"/usr/bin/true/"};
    const std::string_view nul_path{"/usr/bin/true\0suffix", 20U};
    return !privilege::parse_invocation_inspection_arguments(empty).has_value() &&
           !privilege::parse_invocation_inspection_arguments(extra).has_value() &&
           !privilege::parse_invocation_inspection_arguments(relative).has_value() &&
           !privilege::parse_invocation_inspection_arguments(unsafe).has_value() &&
           !privilege::parse_invocation_inspection_arguments(trailing).has_value() &&
           !privilege::parse_invocation_inspection_arguments({&nul_path, 1U}).has_value();
}

[[nodiscard]] auto encodes_measurement_as_pexiv1() -> bool {
    constexpr std::array<std::string_view, 1U> arguments{"/usr/bin/true"};
    const auto parsed = privilege::parse_invocation_inspection_arguments(arguments);
    const auto measured =
        privilege::measure_executable_identity(bytes("/usr/bin/true"), managed_uid);
    if (!parsed.has_value() || !measured.has_value()) {
        return false;
    }
    const auto encoded = privilege::encode_invocation_inspection_record(*parsed, *measured);
    if (!encoded.has_value() || encoded->size() != 5U + 4U + parsed->executable_path.size() + 4U +
                                                       measured->file_identity.size()) {
        return false;
    }
    const std::size_t identity_length_offset = 9U + parsed->executable_path.size();
    constexpr std::array<std::byte, 5U> magic{
        std::byte{'P'}, std::byte{'E'}, std::byte{'X'}, std::byte{'I'}, std::byte{1U},
    };
    return std::equal(magic.begin(), magic.end(), encoded->begin()) &&
           (*encoded)[5U] == std::byte{0U} && (*encoded)[6U] == std::byte{0U} &&
           (*encoded)[7U] == std::byte{0U} &&
           (*encoded)[8U] == static_cast<std::byte>(parsed->executable_path.size()) &&
           std::equal(parsed->executable_path.begin(), parsed->executable_path.end(),
                      encoded->begin() + 9,
                      [](const char character, const std::byte byte) {
                          return static_cast<std::byte>(character) == byte;
                      }) &&
           (*encoded)[identity_length_offset] == std::byte{0U} &&
           (*encoded)[identity_length_offset + 1U] == std::byte{0U} &&
           (*encoded)[identity_length_offset + 2U] == std::byte{0U} &&
           (*encoded)[identity_length_offset + 3U] == std::byte{128U} &&
           std::equal(measured->file_identity.begin(), measured->file_identity.end(),
                      encoded->end() -
                          static_cast<std::ptrdiff_t>(measured->file_identity.size())) &&
           !privilege::encode_invocation_inspection_record(
                *parsed,
                {
                    .path = measured->path,
                    .file_identity =
                        privilege::Bytes(measured->file_identity.size() - 1U, std::byte{'a'}),
                })
                .has_value();
}

struct ChildResult final {
    int status{};
    privilege::Bytes output;
};

[[nodiscard]] auto inspect_subprocess(const char *const binary, const char *const path)
    -> std::optional<ChildResult> {
    std::array<int, 2U> pipe_descriptors{};
    if (::pipe(pipe_descriptors.data()) != 0) {
        return std::nullopt;
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        return std::nullopt;
    }
    if (child == 0) {
        if (::dup2(pipe_descriptors[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        ::execl(binary, binary, path, nullptr);
        _exit(127);
    }
    (void)::close(pipe_descriptors[1]);
    privilege::Bytes output;
    std::array<unsigned char, 512U> buffer{};
    for (;;) {
        const auto count = ::read(pipe_descriptors[0], buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(pipe_descriptors[0]);
            return std::nullopt;
        }
        if (count == 0) {
            break;
        }
        const auto byte_count = static_cast<std::size_t>(count);
        for (std::size_t index{}; index < byte_count; ++index) {
            output.push_back(static_cast<std::byte>(buffer[index]));
        }
    }
    if (::close(pipe_descriptors[0]) != 0) {
        return std::nullopt;
    }
    int status{};
    if (::waitpid(child, &status, 0) != child) {
        return std::nullopt;
    }
    return ChildResult{.status = status, .output = std::move(output)};
}

[[nodiscard]] auto wrapper_reports_measurement_without_execution(const char *const binary) -> bool {
    const auto result = inspect_subprocess(binary, "/usr/bin/true");
    constexpr std::array<std::string_view, 1U> arguments{"/usr/bin/true"};
    const auto parsed = privilege::parse_invocation_inspection_arguments(arguments);
    const auto measured =
        privilege::measure_executable_identity(bytes("/usr/bin/true"), managed_uid);
    if (!result.has_value() || result->status != 0 || !parsed.has_value() ||
        !measured.has_value()) {
        return false;
    }
    const auto expected = privilege::encode_invocation_inspection_record(*parsed, *measured);
    return expected.has_value() && result->output == *expected;
}

[[nodiscard]] auto wrapper_refuses_user_owned_temporary_file(const char *const binary) -> bool {
    const std::filesystem::path temporary = std::filesystem::temp_directory_path() /
                                            ("invocation-inspect-" + std::to_string(::getpid()));
    bool written{};
    {
        std::ofstream output{temporary};
        output << "test";
        written = output.good();
    }
    if (!written) {
        (void)std::filesystem::remove(temporary);
        return false;
    }
    const auto result = inspect_subprocess(binary, temporary.c_str());
    const bool removed = std::filesystem::remove(temporary);
    return result.has_value() && result->status != 0 && result->output.empty() && removed;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 2 || !parses_one_canonical_path() || !refuses_bad_argument_shapes()) {
        return 1;
    }
    if (::getuid() != managed_uid || ::geteuid() != managed_uid) {
        return 0;
    }
    return encodes_measurement_as_pexiv1() &&
                   wrapper_reports_measurement_without_execution(argv[1]) &&
                   wrapper_refuses_user_owned_temporary_file(argv[1])
               ? 0
               : 1;
}
