#include "scope.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

class Key final {
  public:
    Key() {
        EVP_PKEY_CTX *const context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (context == nullptr || EVP_PKEY_keygen_init(context) != 1 ||
            EVP_PKEY_keygen(context, &key_) != 1) {
            EVP_PKEY_CTX_free(context);
            EVP_PKEY_free(key_);
            key_ = nullptr;
        }
        EVP_PKEY_CTX_free(context);
    }
    Key(const Key &) = delete;
    auto operator=(const Key &) -> Key & = delete;
    Key(Key &&) = delete;
    auto operator=(Key &&) -> Key & = delete;
    ~Key() { EVP_PKEY_free(key_); }

    [[nodiscard]] auto valid() const noexcept -> bool { return key_ != nullptr; }
    [[nodiscard]] auto identity() const -> privilege::MachineIdentity {
        std::array<unsigned char, 32> public_key{};
        std::size_t length = public_key.size();
        if (key_ == nullptr || EVP_PKEY_get_raw_public_key(key_, public_key.data(), &length) != 1 ||
            length != public_key.size()) {
            return {};
        }
        privilege::Bytes bytes;
        bytes.reserve(length);
        for (const unsigned char byte : public_key) {
            bytes.push_back(static_cast<std::byte>(byte));
        }
        return {.pinned_key = std::move(bytes)};
    }
    [[nodiscard]] auto sign(const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> {
        EVP_MD_CTX *const context = EVP_MD_CTX_new();
        if (key_ == nullptr || context == nullptr ||
            EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key_) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        std::size_t length{};
        // INVARIANT: std::byte buffer may be passed to OpenSSL as unsigned bytes.
        const auto *const input = reinterpret_cast<const unsigned char *>(record.data());
        if (EVP_DigestSign(context, nullptr, &length, input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        privilege::Bytes signature(length);
        // INVARIANT: signature buffer stores byte-wise OpenSSL output.
        auto *const output = reinterpret_cast<unsigned char *>(signature.data());
        if (EVP_DigestSign(context, output, &length, input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::unavailable};
        }
        EVP_MD_CTX_free(context);
        signature.resize(length);
        return signature;
    }
    [[nodiscard]] auto verify(const privilege::ByteView record,
                              const privilege::ByteView signature) const
        -> privilege::Result<void> {
        EVP_MD_CTX *const context = EVP_MD_CTX_new();
        // INVARIANT: std::byte buffer may be passed to OpenSSL as unsigned bytes.
        const auto *const input = reinterpret_cast<const unsigned char *>(record.data());
        // INVARIANT: std::byte buffer may be passed to OpenSSL as unsigned bytes.
        const auto *const signed_bytes = reinterpret_cast<const unsigned char *>(signature.data());
        if (key_ == nullptr || context == nullptr ||
            EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key_) != 1 ||
            EVP_DigestVerify(context, signed_bytes, signature.size(), input, record.size()) != 1) {
            EVP_MD_CTX_free(context);
            return std::unexpected{privilege::Error::denied};
        }
        EVP_MD_CTX_free(context);
        return {};
    }

  private:
    EVP_PKEY *key_{};
};

class FixtureSigner final : public privilege::StatusRecordSigner {
  public:
    explicit FixtureSigner(const Key &key) : key_{key} {}
    [[nodiscard]] auto sign_status(const privilege::ByteView record) const
        -> privilege::Result<privilege::Bytes> override {
        return key_.sign(record);
    }

  private:
    const Key &key_;
};

class FixtureVerifier final : public privilege::StatusRecordVerifier {
  public:
    FixtureVerifier(const Key &target, const Key &requester)
        : target_{target}, requester_{requester} {}
    [[nodiscard]] auto verify_status(const privilege::MachineIdentity &identity,
                                     const privilege::ByteView record,
                                     const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        const Key *const key = identity.pinned_key == target_.identity().pinned_key ? &target_
                               : identity.pinned_key == requester_.identity().pinned_key
                                   ? &requester_
                                   : nullptr;
        if (key == nullptr) {
            return std::unexpected{privilege::Error::denied};
        }
        return key->verify(record, signature);
    }

  private:
    const Key &target_;
    const Key &requester_;
};

class FixtureAuthority final : public privilege::StatusOwnerAuthority {
  public:
    explicit FixtureAuthority(privilege::RequestOwner owner) : owner_{std::move(owner)} {}
    [[nodiscard]] auto verify_owner(const privilege::KernelPeer &, const privilege::RequestId &)
        -> privilege::Result<privilege::RequestOwner> override {
        ++owner_queries;
        return owner_;
    }
    [[nodiscard]] auto query_outcome(const privilege::RequestId &id)
        -> privilege::Result<privilege::ExecutionResult> override {
        ++outcome_queries;
        return privilege::ExecutionResult{
            .request_id = id,
            .outcome = privilege::Finished{privilege::Exited{.status = 17}},
        };
    }

    unsigned int owner_queries{};
    unsigned int outcome_queries{};
    privilege::RequestOwner owner_;
};

class FixtureNonces final : public privilege::StatusNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        privilege::Nonce value{};
        ++issued;
        value.value.front() = static_cast<std::byte>(issued);
        return value;
    }

    unsigned int issued{};
};

class FixtureClock final : public privilege::StatusClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }
    std::chrono::nanoseconds value{std::chrono::seconds{1}};
};

[[nodiscard]] auto peer() -> privilege::Result<privilege::KernelPeer> {
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    const std::byte marker{1};
    std::array<std::byte, 1> payload{};
    const bool sent = ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
    auto received = sent ? privilege::KernelPeer::receive(sockets[1], payload)
                         : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                               std::unexpected{privilege::Error::unavailable}};
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    return received.has_value() && received->second == 1U && payload.front() == marker
               ? privilege::Result<privilege::KernelPeer>{std::move(received->first)}
               : privilege::Result<privilege::KernelPeer>{
                     std::unexpected{privilege::Error::unavailable}};
}

[[nodiscard]] auto request() -> privilege::RequestId {
    privilege::RequestId value{};
    value.value.front() = std::byte{1};
    return value;
}

[[nodiscard]] auto route() -> privilege::RouteId {
    privilege::RouteId value{};
    value.value.front() = std::byte{2};
    return value;
}

[[nodiscard]] auto owner_for(const privilege::KernelPeer &kernel, const Key &requester)
    -> privilege::RequestOwner {
    return {
        .route_id = route(),
        .scope_id = request(),
        .scope_cgroup = kernel.cgroup_identity(),
        .requester_broker = requester.identity(),
        .caller_uid = kernel.process().uid,
        .original_caller = kernel.process(),
    };
}

[[nodiscard]] auto policy(const Key &target) -> privilege::StatusSessionPolicy {
    privilege::Bytes boot;
    boot.reserve(32U);
    for (unsigned char value{}; value < 32U; ++value) {
        boot.push_back(static_cast<std::byte>(value + 1U));
    }
    return {
        .target_boot_identity = {.value = std::move(boot)},
        .policy_generation = 7U,
        .target_broker = target.identity(),
        .proof_lifetime = std::chrono::seconds{5},
        .maximum_pending = 2U,
    };
}

[[nodiscard]] auto proof_for(const Key &signer, const privilege::SignedStatusChallenge &challenge,
                             const privilege::MachineIdentity &requester,
                             const privilege::UserId uid)
    -> privilege::Result<privilege::StatusProofSubmission> {
    const auto digest = privilege::status_challenge_digest(challenge.challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const privilege::StatusProof proof{
        .request_id = challenge.challenge.request_id,
        .route_id = challenge.challenge.route_id,
        .target_nonce = challenge.challenge.target_nonce,
        .challenge_digest = *digest,
        .requester_broker = requester,
        .requester_uid = uid,
    };
    const auto record = privilege::encode_status_proof(proof);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature = signer.sign(*record);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    return privilege::StatusProofSubmission{.record = *record, .signature = *signature};
}

[[nodiscard]] auto check(const bool result, const std::string_view label) -> bool {
    if (!result) {
        std::cerr << "failed: " << label << '\n';
    }
    return result;
}

[[nodiscard]] auto valid_flow_uses_status_only_records() -> bool {
    const Key target;
    const Key requester;
    auto kernel = peer();
    if (!target.valid() || !requester.valid() || !kernel.has_value()) {
        return false;
    }
    FixtureAuthority authority{owner_for(*kernel, requester)};
    FixtureNonces nonces;
    const FixtureClock clock;
    FixtureSigner signer{target};
    FixtureVerifier verifier{target, requester};
    auto session = privilege::StatusSession::create(policy(target), authority, nonces, signer,
                                                    verifier, clock);
    const auto challenge = session.has_value()
                               ? (*session)->issue(*kernel, request())
                               : privilege::Result<privilege::SignedStatusChallenge>{
                                     std::unexpected{privilege::Error::unavailable}};
    if (!check(challenge.has_value(), "challenge issued") ||
        !check(privilege::decode_status_challenge(challenge->record).has_value(),
               "PST challenge") ||
        !check(challenge->challenge.target_boot_identity.value ==
                       policy(target).target_boot_identity.value &&
                   challenge->challenge.policy_generation == 7U &&
                   challenge->challenge.target_broker.pinned_key == target.identity().pinned_key &&
                   challenge->challenge.requester_broker.pinned_key ==
                       requester.identity().pinned_key,
               "challenge binds raw enrolled identities and policy") ||
        !check(verifier.verify_status(target.identity(), challenge->record, challenge->signature)
                   .has_value(),
               "target signature verifies")) {
        return false;
    }
    const auto submission =
        proof_for(requester, *challenge, requester.identity(), kernel->process().uid);
    const auto outcome = submission.has_value()
                             ? (*session)->answer(*kernel, *submission)
                             : privilege::Result<privilege::SignedStatusOutcome>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(outcome.has_value(), "matching proof returns outcome") &&
           check(authority.outcome_queries == 1U, "status queries outcome once") &&
           check(privilege::decode_status_outcome(outcome->record).has_value(), "PST outcome") &&
           check(verifier.verify_status(target.identity(), outcome->record, outcome->signature)
                     .has_value(),
                 "outcome target signature verifies") &&
           check(std::holds_alternative<privilege::Finished>(outcome->outcome.outcome),
                 "status preserves observed terminal outcome");
}

[[nodiscard]] auto invalid_proof_does_not_consume_but_replay_does() -> bool {
    const Key target;
    const Key requester;
    const Key attacker;
    auto kernel = peer();
    if (!target.valid() || !requester.valid() || !attacker.valid() || !kernel.has_value()) {
        return false;
    }
    FixtureAuthority authority{owner_for(*kernel, requester)};
    FixtureNonces nonces;
    const FixtureClock clock;
    FixtureSigner signer{target};
    FixtureVerifier verifier{target, requester};
    auto session = privilege::StatusSession::create(policy(target), authority, nonces, signer,
                                                    verifier, clock);
    const auto challenge = session.has_value()
                               ? (*session)->issue(*kernel, request())
                               : privilege::Result<privilege::SignedStatusChallenge>{
                                     std::unexpected{privilege::Error::unavailable}};
    if (!challenge.has_value()) {
        return false;
    }
    const auto invalid =
        proof_for(attacker, *challenge, requester.identity(), kernel->process().uid);
    const auto valid =
        proof_for(requester, *challenge, requester.identity(), kernel->process().uid);
    const auto refused = invalid.has_value()
                             ? (*session)->answer(*kernel, *invalid)
                             : privilege::Result<privilege::SignedStatusOutcome>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto accepted = valid.has_value() ? (*session)->answer(*kernel, *valid)
                                            : privilege::Result<privilege::SignedStatusOutcome>{
                                                  std::unexpected{privilege::Error::invalid_input}};
    const auto replay = valid.has_value() ? (*session)->answer(*kernel, *valid)
                                          : privilege::Result<privilege::SignedStatusOutcome>{
                                                std::unexpected{privilege::Error::invalid_input}};
    return check(!refused.has_value(), "foreign requester signature refused") &&
           check(accepted.has_value(), "valid requester proof survives failed forgery") &&
           check(!replay.has_value(), "nonce is one use after valid proof") &&
           check(authority.outcome_queries == 1U, "replay cannot query outcome");
}

[[nodiscard]] auto expired_or_unbound_owner_never_reveals_status() -> bool {
    const Key target;
    const Key requester;
    auto kernel = peer();
    if (!target.valid() || !requester.valid() || !kernel.has_value()) {
        return false;
    }
    FixtureAuthority authority{owner_for(*kernel, requester)};
    FixtureNonces nonces;
    FixtureClock clock;
    FixtureSigner signer{target};
    FixtureVerifier verifier{target, requester};
    auto session = privilege::StatusSession::create(policy(target), authority, nonces, signer,
                                                    verifier, clock);
    const auto challenge = session.has_value()
                               ? (*session)->issue(*kernel, request())
                               : privilege::Result<privilege::SignedStatusChallenge>{
                                     std::unexpected{privilege::Error::unavailable}};
    if (!challenge.has_value()) {
        return false;
    }
    const auto submission =
        proof_for(requester, *challenge, requester.identity(), kernel->process().uid);
    clock.value += std::chrono::seconds{5};
    const auto expired = submission.has_value()
                             ? (*session)->answer(*kernel, *submission)
                             : privilege::Result<privilege::SignedStatusOutcome>{
                                   std::unexpected{privilege::Error::invalid_input}};
    authority.owner_.caller_uid += 1U;
    const auto unbound = (*session)->issue(*kernel, request());
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "expired challenge refuses") &&
           check(!unbound.has_value(), "owner must bind peer UID") &&
           check(authority.outcome_queries == 0U, "refusals never query an outcome");
}

[[nodiscard]] auto changed_owner_refuses_before_status_query() -> bool {
    const Key target;
    const Key requester;
    auto kernel = peer();
    if (!target.valid() || !requester.valid() || !kernel.has_value()) {
        return false;
    }
    FixtureAuthority authority{owner_for(*kernel, requester)};
    FixtureNonces nonces;
    const FixtureClock clock;
    FixtureSigner signer{target};
    FixtureVerifier verifier{target, requester};
    auto session = privilege::StatusSession::create(policy(target), authority, nonces, signer,
                                                    verifier, clock);
    const auto challenge = session.has_value()
                               ? (*session)->issue(*kernel, request())
                               : privilege::Result<privilege::SignedStatusChallenge>{
                                     std::unexpected{privilege::Error::unavailable}};
    if (!challenge.has_value()) {
        return false;
    }
    const auto submission =
        proof_for(requester, *challenge, requester.identity(), kernel->process().uid);
    authority.owner_.requester_broker = target.identity();
    const auto refused = submission.has_value()
                             ? (*session)->answer(*kernel, *submission)
                             : privilege::Result<privilege::SignedStatusOutcome>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(!refused.has_value(), "changed owner refuses pending challenge") &&
           check(authority.outcome_queries == 0U, "changed owner cannot query status");
}

} // namespace

auto main() -> int {
    return valid_flow_uses_status_only_records() &&
                   invalid_proof_does_not_consume_but_replay_does() &&
                   expired_or_unbound_owner_never_reveals_status() &&
                   changed_owner_refuses_before_status_query()
               ? 0
               : 1;
}
