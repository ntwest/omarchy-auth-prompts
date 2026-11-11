#include "seat_boot_proof.hpp"

#include "seat_observation.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::array magic{
    std::byte{'S'}, std::byte{'B'}, std::byte{'P'}, std::byte{1}, std::byte{0xB9},
};
constexpr std::size_t maximum_identity_bytes{512U};
constexpr std::size_t boot_identity_bytes{32U};
constexpr std::size_t maximum_record_bytes{4'096U};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &bytes) noexcept -> bool {
    return std::ranges::any_of(bytes, [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_identity(const MachineIdentity &identity) noexcept -> bool {
    return !identity.pinned_key.empty() && identity.pinned_key.size() <= maximum_identity_bytes;
}

[[nodiscard]] auto valid_boot(const BootIdentity &boot) noexcept -> bool {
    return boot.value.size() == boot_identity_bytes &&
           std::ranges::any_of(boot.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto valid_proof(const SeatBootProof &proof) noexcept -> bool {
    return nonzero(proof.request_id.value) && nonzero(proof.route_id.value) &&
           nonzero(proof.target_preflight_nonce.value) && valid_identity(proof.target_broker) &&
           valid_identity(proof.target_route) && valid_identity(proof.seat_broker) &&
           valid_identity(proof.seat_route) && valid_boot(proof.target_boot_identity) &&
           valid_boot(proof.seat_boot_identity);
}

[[nodiscard]] auto valid_expected(const SeatBootProofExpected &expected) noexcept -> bool {
    return nonzero(expected.request_id.value) && nonzero(expected.route_id.value) &&
           nonzero(expected.target_preflight_nonce.value) &&
           valid_identity(expected.target_broker) && valid_identity(expected.target_route) &&
           valid_identity(expected.seat_broker) && valid_identity(expected.seat_route) &&
           valid_boot(expected.target_boot_identity);
}

[[nodiscard]] auto same_binding(const SeatBootProofExpected &left,
                                const SeatBootProof &right) noexcept -> bool {
    return left.request_id.value == right.request_id.value &&
           left.route_id.value == right.route_id.value &&
           left.target_preflight_nonce.value == right.target_preflight_nonce.value &&
           left.target_broker.pinned_key == right.target_broker.pinned_key &&
           left.target_route.pinned_key == right.target_route.pinned_key &&
           left.seat_broker.pinned_key == right.seat_broker.pinned_key &&
           left.seat_route.pinned_key == right.seat_route.pinned_key &&
           left.target_boot_identity.value == right.target_boot_identity.value;
}

class Writer final {
  public:
    [[nodiscard]] auto bytes(const ByteView value) -> bool {
        if (value.size() > maximum_record_bytes - contents_.size()) {
            return false;
        }
        contents_.insert(contents_.end(), value.begin(), value.end());
        return true;
    }

    [[nodiscard]] auto blob(const ByteView value) -> bool {
        if (value.empty() || value.size() > std::numeric_limits<std::uint32_t>::max()) {
            return false;
        }
        const auto length = static_cast<std::uint32_t>(value.size());
        const std::array prefix{
            static_cast<std::byte>(length >> 24U),
            static_cast<std::byte>(length >> 16U),
            static_cast<std::byte>(length >> 8U),
            static_cast<std::byte>(length),
        };
        return bytes(prefix) && bytes(value);
    }

    [[nodiscard]] auto release() && -> Bytes { return std::move(contents_); }

  private:
    Bytes contents_;
};

class Reader final {
  public:
    explicit Reader(const ByteView record) noexcept : record_{record} {}

    [[nodiscard]] auto fixed(const std::size_t size) -> Result<Bytes> {
        if (size > record_.size() - offset_) {
            return std::unexpected{Error::invalid_input};
        }
        const ByteView field = record_.subspan(offset_, size);
        offset_ += size;
        return Bytes{field.begin(), field.end()};
    }

    [[nodiscard]] auto blob(const std::size_t maximum) -> Result<Bytes> {
        const auto prefix = fixed(4U);
        if (!prefix.has_value()) {
            return std::unexpected{prefix.error()};
        }
        std::uint32_t size{};
        for (const std::byte item : *prefix) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(item);
        }
        if (size == 0U || size > maximum) {
            return std::unexpected{Error::invalid_input};
        }
        return fixed(size);
    }

    [[nodiscard]] auto at_end() const noexcept -> bool { return offset_ == record_.size(); }

  private:
    ByteView record_;
    std::size_t offset_{};
};

} // namespace

auto encode_seat_boot_proof_record(const SeatBootProof &proof) -> Result<Bytes> {
    Writer writer;
    if (!valid_proof(proof) || !writer.bytes(magic) || !writer.bytes(proof.request_id.value) ||
        !writer.bytes(proof.route_id.value) || !writer.bytes(proof.target_preflight_nonce.value) ||
        !writer.blob(proof.target_broker.pinned_key) ||
        !writer.blob(proof.target_route.pinned_key) || !writer.blob(proof.seat_broker.pinned_key) ||
        !writer.blob(proof.seat_route.pinned_key) ||
        !writer.blob(proof.target_boot_identity.value) ||
        !writer.blob(proof.seat_boot_identity.value)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::move(writer).release();
}

auto decode_seat_boot_proof_record(const ByteView record) -> Result<SeatBootProof> {
    if (record.size() < magic.size() || record.size() > maximum_record_bytes ||
        !std::ranges::equal(record.first(magic.size()), magic)) {
        return std::unexpected{Error::invalid_input};
    }
    Reader reader{record.subspan(magic.size())};
    const auto request = reader.fixed(16U);
    const auto route = reader.fixed(16U);
    const auto nonce = reader.fixed(32U);
    const auto target_broker = reader.blob(maximum_identity_bytes);
    const auto target_route = reader.blob(maximum_identity_bytes);
    const auto seat_broker = reader.blob(maximum_identity_bytes);
    const auto seat_route = reader.blob(maximum_identity_bytes);
    const auto target_boot = reader.blob(boot_identity_bytes);
    const auto seat_boot = reader.blob(boot_identity_bytes);
    if (!request.has_value() || !route.has_value() || !nonce.has_value() ||
        !target_broker.has_value() || !target_route.has_value() || !seat_broker.has_value() ||
        !seat_route.has_value() || !target_boot.has_value() || !seat_boot.has_value() ||
        !reader.at_end()) {
        return std::unexpected{Error::invalid_input};
    }
    SeatBootProof proof{};
    std::ranges::copy(*request, proof.request_id.value.begin());
    std::ranges::copy(*route, proof.route_id.value.begin());
    std::ranges::copy(*nonce, proof.target_preflight_nonce.value.begin());
    proof.target_broker.pinned_key = *target_broker;
    proof.target_route.pinned_key = *target_route;
    proof.seat_broker.pinned_key = *seat_broker;
    proof.seat_route.pinned_key = *seat_route;
    proof.target_boot_identity.value = *target_boot;
    proof.seat_boot_identity.value = *seat_boot;
    return valid_proof(proof) ? Result<SeatBootProof>{std::move(proof)}
                              : Result<SeatBootProof>{std::unexpected{Error::invalid_input}};
}

auto RetainedSeatBootPreflight::create(SeatBootProofExpected expected,
                                       const std::chrono::nanoseconds deadline,
                                       const SeatObservationClock &clock)
    -> Result<std::unique_ptr<RetainedSeatBootPreflight>> {
    const auto issued_at = clock.now();
    if (!valid_expected(expected) || deadline <= issued_at) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RetainedSeatBootPreflight>(std::move(expected), issued_at, deadline,
                                                       clock, ConstructionToken{});
}

auto RetainedSeatBootPreflight::expired() const noexcept -> bool {
    const auto now = clock_.now();
    return now < issued_at_ || now >= deadline_;
}

auto RetainedSeatBootPreflight::reserve() -> Result<void> {
    const std::scoped_lock lock{mutex_};
    if (revoked_) {
        return std::unexpected{Error::cancelled};
    }
    if (expired()) {
        return std::unexpected{Error::expired};
    }
    if (reserved_ || consumed_) {
        return std::unexpected{Error::denied};
    }
    reserved_ = true;
    return {};
}

auto RetainedSeatBootPreflight::consume() -> Result<void> {
    const std::scoped_lock lock{mutex_};
    if (!reserved_ || consumed_) {
        return std::unexpected{Error::denied};
    }
    reserved_ = false;
    if (revoked_) {
        return std::unexpected{Error::cancelled};
    }
    if (expired()) {
        return std::unexpected{Error::expired};
    }
    consumed_ = true;
    return {};
}

auto RetainedSeatBootPreflight::release() -> void {
    const std::scoped_lock lock{mutex_};
    reserved_ = false;
}

auto RetainedSeatBootPreflight::revoke() -> void {
    const std::scoped_lock lock{mutex_};
    revoked_ = true;
}

auto SeatBootProofAdmission::create(RetainedSeatBootPreflight &preflight,
                                    SeatBootProofVerifier &verifier)
    -> Result<std::unique_ptr<SeatBootProofAdmission>> {
    return std::make_unique<SeatBootProofAdmission>(preflight, verifier, ConstructionToken{});
}

auto SeatBootProofAdmission::accept(const SignedSeatBootProof &submission)
    -> Result<SeatObservationContext> {
    const SeatBootProofExpected &expected = preflight_.expected();
    if (!same_binding(expected, submission.proof) || submission.signature.empty() ||
        submission.signature.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::denied};
    }
    const auto record = encode_seat_boot_proof_record(submission.proof);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto reserved = preflight_.reserve();
    if (!reserved.has_value()) {
        return std::unexpected{reserved.error()};
    }
    const auto verified = verifier_.verify(expected.seat_broker, *record, submission.signature);
    if (!verified.has_value()) {
        preflight_.release();
        return std::unexpected{verified.error()};
    }
    const auto consumed = preflight_.consume();
    if (!consumed.has_value()) {
        return std::unexpected{consumed.error()};
    }
    return SeatObservationContext{
        .request_id = expected.request_id,
        .route_id = expected.route_id,
        .target_preflight_nonce = expected.target_preflight_nonce,
        .seat_broker = expected.seat_broker,
        .seat_boot_identity = submission.proof.seat_boot_identity,
    };
}

} // namespace omarchy::privilege
