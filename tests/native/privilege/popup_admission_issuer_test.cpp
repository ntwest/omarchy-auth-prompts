#include "popup_admission_issuer.hpp"

#include "popup_admission.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <sys/socket.h>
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

template <std::size_t Size>
[[nodiscard]] auto filled(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto broker_identity() -> privilege::MachineIdentity {
    privilege::Bytes result;
    result.reserve(51U);
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{11}});
    constexpr std::string_view algorithm{"ssh-ed25519"};
    for (const char character : algorithm) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    result.insert(result.end(), {std::byte{}, std::byte{}, std::byte{}, std::byte{32}});
    result.insert(result.end(), 32U, std::byte{7});
    return {.pinned_key = std::move(result)};
}

[[nodiscard]] auto admission() -> privilege::PopupAdmission {
    return {
        .request_id = {.value = filled<16U>(std::byte{1})},
        .request_key = bytes("0123456789abcdef0123456789abcdef"),
        .target_challenge_digest = {.value = privilege::Bytes(32U, std::byte{2})},
        .displayed_card_digest = {.value = privilege::Bytes(32U, std::byte{3})},
        .reply_socket_address =
            {
                std::byte{},
                std::byte{'r'},
                std::byte{'e'},
                std::byte{'p'},
                std::byte{'l'},
                std::byte{'y'},
            },
        .reply_server_uid = 0U,
        .reply_server_pid = 77,
        .reply_server_start = 88U,
        .issued_at = std::chrono::seconds{10},
        .admission_open_expires_at = std::chrono::seconds{11},
        .reply_expires_at = std::chrono::seconds{120},
        .issuer_broker = broker_identity(),
        .issuer_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .approval_seat = {.pinned_key = bytes("omarchy-legion-laptop")},
        .selected_key = {.value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
        .one_use_nonce = {.value = filled<32U>(std::byte{5})},
    };
}

class FixtureSigner final : public privilege::PopupAdmissionRecordSigner {
  public:
    [[nodiscard]] auto sign_popup_admission_v1(const privilege::ByteView canonical_record)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        record.assign(canonical_record.begin(), canonical_record.end());
        return result;
    }

    unsigned int calls{};
    privilege::Bytes record;
    privilege::Result<privilege::Bytes> result{bytes("signature")};
};

struct FixtureIssuer final {
    FixtureSigner *signer{};
    std::unique_ptr<privilege::RootPopupAdmissionIssuer> issuer;
};

[[nodiscard]] auto make_issuer() -> privilege::Result<FixtureIssuer> {
    auto signer = std::make_unique<FixtureSigner>();
    FixtureSigner *const signer_view = signer.get();
    auto issuer = privilege::RootPopupAdmissionIssuer::create_for_testing(broker_identity(),
                                                                          std::move(signer));
    if (!issuer.has_value()) {
        return std::unexpected{issuer.error()};
    }
    return FixtureIssuer{.signer = signer_view, .issuer = std::move(*issuer)};
}

[[nodiscard]] auto signs_only_a_canonical_admission_for_its_fixed_issuer() -> bool {
    auto fixture = make_issuer();
    const auto value = admission();
    if (!fixture.has_value()) {
        return false;
    }
    const auto expected = privilege::encode_popup_admission_record(value);
    const auto signed_admission = fixture->issuer->issue(value);
    return check(expected.has_value(), "fixture admission encodes") &&
           check(signed_admission.has_value(), "fixed issuer signs canonical admission") &&
           check(fixture->signer->calls == 1U, "signer receives one request") &&
           check(fixture->signer->record == *expected, "signer receives exact PUA record") &&
           check(signed_admission->admission.request_id.value == value.request_id.value,
                 "issuer returns original admission") &&
           check(signed_admission->signature == bytes("signature"),
                 "issuer preserves helper signature bytes");
}

[[nodiscard]] auto refuses_an_admission_with_another_issuer() -> bool {
    auto fixture = make_issuer();
    auto value = admission();
    value.issuer_broker.pinned_key.back() = std::byte{8};
    if (!fixture.has_value()) {
        return false;
    }
    const auto signed_admission = fixture->issuer->issue(value);
    return check(!signed_admission.has_value() &&
                     signed_admission.error() == privilege::Error::denied,
                 "different issuer refuses") &&
           check(fixture->signer->calls == 0U, "different issuer never reaches signer");
}

[[nodiscard]] auto refuses_a_malformed_admission_before_signing() -> bool {
    auto fixture = make_issuer();
    auto value = admission();
    value.one_use_nonce.value.fill(std::byte{});
    if (!fixture.has_value()) {
        return false;
    }
    const auto signed_admission = fixture->issuer->issue(value);
    return check(!signed_admission.has_value() &&
                     signed_admission.error() == privilege::Error::invalid_input,
                 "malformed PUA refuses") &&
           check(fixture->signer->calls == 0U, "malformed PUA never reaches signer");
}

[[nodiscard]] auto propagates_a_signer_failure_without_a_signature() -> bool {
    auto fixture = make_issuer();
    if (!fixture.has_value()) {
        return false;
    }
    fixture->signer->result = std::unexpected{privilege::Error::unavailable};
    const auto signed_admission = fixture->issuer->issue(admission());
    return check(!signed_admission.has_value() &&
                     signed_admission.error() == privilege::Error::unavailable,
                 "signer failure fails closed") &&
           check(fixture->signer->calls == 1U, "signer failure has one bounded request");
}

[[nodiscard]] auto binds_the_signer_to_popup_admission_v1() -> bool {
    auto fixture = make_issuer();
    if (!fixture.has_value()) {
        return false;
    }
    const auto signed_admission = fixture->issuer->issue(admission());
    constexpr std::array expected_magic{
        std::byte{'P'}, std::byte{'U'}, std::byte{'A'}, std::byte{1}, std::byte{0xB7},
    };
    return check(signed_admission.has_value(), "popup admission signs") &&
           check(fixture->signer->record.size() >= expected_magic.size() &&
                     std::ranges::equal(
                         privilege::ByteView{fixture->signer->record}.first(expected_magic.size()),
                         expected_magic),
                 "signer receives only the B7 popup-admission-v1 record");
}

[[nodiscard]] auto stops_writing_at_the_deadline_when_the_helper_does_not_read() -> bool {
    std::array<int, 2> pair{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return false;
    }
    const privilege::Bytes record(1U << 20U, std::byte{1});
    const auto started = std::chrono::steady_clock::now();
    const bool sent = privilege::popup_admission_issuer_write_all_for_test(
        pair.front(), record, std::chrono::milliseconds{20});
    const auto elapsed = std::chrono::steady_clock::now() - started;
    (void)::close(pair.front());
    (void)::close(pair.back());
    return check(!sent, "stalled helper input stops at the deadline") &&
           check(elapsed < std::chrono::milliseconds{500},
                 "stalled helper never blocks the issuer");
}

} // namespace

auto main() -> int {
    return signs_only_a_canonical_admission_for_its_fixed_issuer() &&
                   refuses_an_admission_with_another_issuer() &&
                   refuses_a_malformed_admission_before_signing() &&
                   propagates_a_signer_failure_without_a_signature() &&
                   binds_the_signer_to_popup_admission_v1() &&
                   stops_writing_at_the_deadline_when_the_helper_does_not_read()
               ? 0
               : 1;
}
