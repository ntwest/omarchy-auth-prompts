#include "seat_key_binding.hpp"

#include "seat_popup_service.hpp"

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto identity(const std::string_view public_key) -> privilege::MachineIdentity {
    return {.pinned_key = bytes(public_key)};
}

[[nodiscard]] auto base64_value(const char character) -> std::optional<std::uint8_t> {
    if (character >= 'A' && character <= 'Z') {
        return static_cast<std::uint8_t>(character - 'A');
    }
    if (character >= 'a' && character <= 'z') {
        return static_cast<std::uint8_t>(character - 'a' + 26);
    }
    if (character >= '0' && character <= '9') {
        return static_cast<std::uint8_t>(character - '0' + 52);
    }
    if (character == '+') {
        return 62U;
    }
    if (character == '/') {
        return 63U;
    }
    return std::nullopt;
}

[[nodiscard]] auto decoded_public_blob(const std::string_view public_line)
    -> std::optional<privilege::Bytes> {
    constexpr std::string_view key_type{"ssh-ed25519 "};
    if (!public_line.starts_with(key_type)) {
        return std::nullopt;
    }
    const std::string_view encoded = public_line.substr(key_type.size());
    if (encoded.empty() || encoded.size() % 4U != 0U) {
        return std::nullopt;
    }
    privilege::Bytes decoded;
    decoded.reserve(encoded.size() / 4U * 3U);
    for (std::size_t offset{}; offset < encoded.size(); offset += 4U) {
        const bool third_padding = encoded[offset + 2U] == '=';
        const bool fourth_padding = encoded[offset + 3U] == '=';
        if ((third_padding && !fourth_padding) ||
            ((third_padding || fourth_padding) && offset + 4U != encoded.size())) {
            return std::nullopt;
        }
        const auto first = base64_value(encoded[offset]);
        const auto second = base64_value(encoded[offset + 1U]);
        const auto third =
            third_padding ? std::optional<std::uint8_t>{0U} : base64_value(encoded[offset + 2U]);
        const auto fourth =
            fourth_padding ? std::optional<std::uint8_t>{0U} : base64_value(encoded[offset + 3U]);
        if (!first.has_value() || !second.has_value() || !third.has_value() ||
            !fourth.has_value()) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<std::byte>(static_cast<unsigned int>(*first) * 4U +
                                                 static_cast<unsigned int>(*second) / 16U));
        if (!third_padding) {
            decoded.push_back(static_cast<std::byte>(static_cast<unsigned int>(*second) * 16U +
                                                     static_cast<unsigned int>(*third) / 4U));
        }
        if (!fourth_padding) {
            decoded.push_back(static_cast<std::byte>(static_cast<unsigned int>(*third) * 64U +
                                                     static_cast<unsigned int>(*fourth)));
        }
    }
    return decoded;
}

[[nodiscard]] auto generate_ed25519_key(const std::filesystem::path &path) -> bool {
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        char executable[] = "/usr/bin/ssh-keygen";
        char quiet_option[] = "-q";
        char type_option[] = "-t";
        char type[] = "ed25519";
        char passphrase_option[] = "-N";
        char empty_passphrase[] = "";
        char file_option[] = "-f";
        std::string argument = path.string();
        char *const arguments[]{
            executable,       quiet_option, type_option,     type,    passphrase_option,
            empty_passphrase, file_option,  argument.data(), nullptr,
        };
        char *const environment[]{nullptr};
        ::execve(executable, arguments, environment);
        _exit(127);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

[[nodiscard]] auto public_identity_for(const std::filesystem::path &key)
    -> std::optional<privilege::MachineIdentity> {
    std::ifstream input{key.string() + ".pub"};
    std::string line;
    if (!std::getline(input, line)) {
        return std::nullopt;
    }
    const std::size_t comment = line.find_first_of(" \t", std::string_view{"ssh-ed25519 "}.size());
    const auto blob = decoded_public_blob(line.substr(0U, comment));
    if (!blob.has_value()) {
        return std::nullopt;
    }
    return privilege::MachineIdentity{.pinned_key = *blob};
}

class FixtureProof final : public privilege::SeatKeyBindingProof {
  public:
    explicit FixtureProof(privilege::MachineIdentity bound_identity)
        : bound_identity_{std::move(bound_identity)} {}

    [[nodiscard]] auto prove(const std::filesystem::path &private_key,
                             const privilege::MachineIdentity &enrolled_identity) const
        -> privilege::Result<void> override {
        ++calls_;
        received_key_ = private_key;
        return enrolled_identity.pinned_key == bound_identity_.pinned_key
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto calls() const noexcept -> unsigned int { return calls_; }
    [[nodiscard]] auto received_key() const -> const std::filesystem::path & {
        return received_key_;
    }

  private:
    privilege::MachineIdentity bound_identity_;
    mutable unsigned int calls_{};
    mutable std::filesystem::path received_key_;
};

struct Fixture final {
    std::filesystem::path directory;
    std::filesystem::path key;
};

[[nodiscard]] auto create_fixture() -> Fixture {
    const auto directory = std::filesystem::temp_directory_path() /
                           ("seat-key-binding-test-" + std::to_string(::getpid()));
    std::error_code error;
    if (!std::filesystem::create_directory(directory, error) || error) {
        return {};
    }
    const std::filesystem::path marker = directory / ".nobackup";
    const std::filesystem::path key = directory / "seat-broker";
    std::ofstream marker_output{marker};
    std::ofstream key_output{key};
    marker_output << "";
    key_output << "test private key";
    key_output.close();
    if (!marker_output.good() || !key_output.good() ||
        ::chmod(key.c_str(), S_IRUSR | S_IWUSR) != 0) {
        std::filesystem::remove_all(directory, error);
        return {};
    }
    return Fixture{.directory = directory, .key = key};
}

auto remove_fixture(const Fixture &fixture) -> void {
    std::error_code error;
    std::filesystem::remove_all(fixture.directory, error);
}

[[nodiscard]] auto testing_options() -> privilege::detail::SeatKeyBindingVerificationOptions {
    return {
        .expected_owner = ::getuid(),
        .require_root_caller = false,
        .require_secure_root_ancestors = false,
    };
}

[[nodiscard]] auto match_reaches_proof_with_exact_enrollment() -> bool {
    const Fixture fixture = create_fixture();
    if (!check(!fixture.directory.empty(), "fixture creates")) {
        return false;
    }
    const auto enrolled = identity("ssh-ed25519 matching-public-blob");
    const FixtureProof proof{enrolled};
    const auto result = privilege::detail::verify_seat_key_binding_for_testing(
        fixture.key, enrolled, testing_options(), proof);
    const bool passed =
        check(result.has_value(), "matching public enrollment is accepted") &&
        check(proof.calls() == 1U, "matching enrollment invokes the prover") &&
        check(proof.received_key() == fixture.key, "prover receives the fixed private-key path");
    remove_fixture(fixture);
    return passed;
}

[[nodiscard]] auto mismatched_enrollment_is_denied() -> bool {
    const Fixture fixture = create_fixture();
    if (!check(!fixture.directory.empty(), "fixture creates")) {
        return false;
    }
    const FixtureProof proof{identity("ssh-ed25519 matching-public-blob")};
    const auto result = privilege::detail::verify_seat_key_binding_for_testing(
        fixture.key, identity("ssh-ed25519 different-public-blob"), testing_options(), proof);
    const bool passed = check(!result.has_value() && result.error() == privilege::Error::denied,
                              "mismatched public enrollment is denied") &&
                        check(proof.calls() == 1U, "mismatch reaches the cryptographic proof");
    remove_fixture(fixture);
    return passed;
}

[[nodiscard]] auto unsafe_files_are_refused_before_proof() -> bool {
    const Fixture fixture = create_fixture();
    if (!check(!fixture.directory.empty(), "fixture creates")) {
        return false;
    }
    const auto enrolled = identity("ssh-ed25519 matching-public-blob");
    const FixtureProof proof{enrolled};
    const std::filesystem::path link = fixture.directory / "seat-broker-link";
    const bool linked = ::symlink(fixture.key.c_str(), link.c_str()) == 0;
    const auto symlink_result = privilege::detail::verify_seat_key_binding_for_testing(
        link, enrolled, testing_options(), proof);
    const bool mode_changed = ::chmod(fixture.key.c_str(), S_IRUSR | S_IWUSR | S_IRGRP) == 0;
    const auto mode_result = privilege::detail::verify_seat_key_binding_for_testing(
        fixture.key, enrolled, testing_options(), proof);
    const auto missing_result = privilege::detail::verify_seat_key_binding_for_testing(
        fixture.directory / "missing", enrolled, testing_options(), proof);
    const auto wrong_owner_options = privilege::detail::SeatKeyBindingVerificationOptions{
        .expected_owner = ::getuid() == 0U ? 1U : 0U,
        .require_root_caller = false,
        .require_secure_root_ancestors = false,
    };
    (void)::chmod(fixture.key.c_str(), S_IRUSR | S_IWUSR);
    const auto owner_result = privilege::detail::verify_seat_key_binding_for_testing(
        fixture.key, enrolled, wrong_owner_options, proof);
    const bool passed = check(linked, "symlink fixture creates") &&
                        check(!symlink_result.has_value(), "symlink key is refused") &&
                        check(mode_changed, "unsafe mode fixture creates") &&
                        check(!mode_result.has_value(), "group-readable key is refused") &&
                        check(!missing_result.has_value(), "missing key is refused") &&
                        check(!owner_result.has_value(), "wrong key owner is refused") &&
                        check(proof.calls() == 0U, "unsafe files never reach the prover");
    remove_fixture(fixture);
    return passed;
}

[[nodiscard]] auto production_ssh_keygen_proof_matches_only_its_key() -> bool {
    const Fixture fixture = create_fixture();
    if (!check(!fixture.directory.empty(), "production fixture creates")) {
        return false;
    }
    const std::filesystem::path generated_key = fixture.directory / "generated-seat-broker";
    const std::filesystem::path other_key = fixture.directory / "other-seat-broker";
    const bool generated = generate_ed25519_key(generated_key) && generate_ed25519_key(other_key);
    const auto enrolled = generated ? public_identity_for(generated_key) : std::nullopt;
    const auto mismatched = generated ? public_identity_for(other_key) : std::nullopt;
    const auto options = testing_options();
    const auto match =
        enrolled.has_value()
            ? privilege::detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
                  generated_key, *enrolled, options)
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    const auto mismatch =
        mismatched.has_value()
            ? privilege::detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
                  generated_key, *mismatched, options)
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    const auto injected_pidfd_failure =
        enrolled.has_value()
            ? privilege::detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
                  generated_key, *enrolled, options, true)
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    const bool passed =
        check(generated, "ssh-keygen creates real Ed25519 fixtures") &&
        check(enrolled.has_value(), "generated public key decodes") &&
        check(mismatched.has_value(), "second generated public key decodes") &&
        check(match.has_value(), "production ssh-keygen proof accepts matching key") &&
        check(!mismatch.has_value() && mismatch.error() == privilege::Error::denied,
              "production ssh-keygen proof refuses a different key") &&
        check(!injected_pidfd_failure.has_value() &&
                  injected_pidfd_failure.error() == privilege::Error::unavailable,
              "pidfd creation failure refuses before ssh-keygen can start");
    remove_fixture(fixture);
    return passed;
}

class BindingCancellation final : public privilege::SeatPopupReplyGuard {
  public:
    [[nodiscard]] auto check() const -> privilege::Result<void> override {
        return ++calls < 2U ? privilege::Result<void>{}
                            : privilege::Result<void>{std::unexpected{privilege::Error::cancelled}};
    }
    mutable unsigned int calls{};
};

[[nodiscard]] auto binding_helper_observes_cancellation() -> bool {
    const auto fixture = create_fixture();
    const BindingCancellation guard;
    const auto result = privilege::detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
        fixture.key, identity("test"), testing_options(), false, &guard);
    remove_fixture(fixture);
    return check(!result.has_value() && result.error() == privilege::Error::cancelled &&
                     guard.calls == 2U,
                 "binding helper is killed and reaped when approval is cancelled");
}

[[nodiscard]] auto hardware_public_line_keeps_exact_application() -> bool {
    const auto valid = bytes(
        "sk-ssh-ed25519@openssh.com "
        "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICOLfb8sDuYqE/H0ERmDpaRCLkGql1pgt1OEtSS/LEV9"
        "AAAAB3NzaDpudHc= comment\n");
    const auto decoded = privilege::detail::decode_seat_hardware_public_key_for_testing(valid);
    auto wrong_application = valid;
    // Change the final application bytes without changing base64 syntax or key length.
    wrong_application[wrong_application.size() - 11U] = std::byte{'A'};
    const auto wrong =
        privilege::detail::decode_seat_hardware_public_key_for_testing(wrong_application);
    const auto software = privilege::detail::decode_seat_hardware_public_key_for_testing(bytes(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"));
    return check(decoded.has_value() && decoded->size() == 77U,
                 "hardware handle public output preserves exact SK blob and ssh:ntw application") &&
           check(!wrong.has_value() && !software.has_value(),
                 "wrong application and software keys cannot bind a hardware handle");
}

} // namespace

auto main() -> int {
    return match_reaches_proof_with_exact_enrollment() && mismatched_enrollment_is_denied() &&
                   unsafe_files_are_refused_before_proof() &&
                   production_ssh_keygen_proof_matches_only_its_key() &&
                   hardware_public_line_keeps_exact_application() &&
                   binding_helper_observes_cancellation()
               ? 0
               : 1;
}
