#pragma once

#include "scope.hpp"

#include <sys/types.h>
#include <utility>

namespace omarchy::privilege {

// The broker owns this pair after PIRQ admission. No caller can recover the descriptors from the
// queue record; later direct-output binding may only borrow them after revalidation.
class OutputWriterPair final {
  public:
    OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer) noexcept;
    OutputWriterPair(const OutputWriterPair &) = delete;
    auto operator=(const OutputWriterPair &) -> OutputWriterPair & = delete;
    OutputWriterPair(OutputWriterPair &&) noexcept = default;
    auto operator=(OutputWriterPair &&) noexcept -> OutputWriterPair & = default;
    ~OutputWriterPair() = default;

    [[nodiscard]] static auto capture(OutputWriterPair writers) -> Result<OutputWriterPair>;
    [[nodiscard]] auto verify_live() const -> Result<void>;

  private:
    struct Identity final {
        dev_t device{};
        ino_t inode{};
    };

    OutputWriterPair(ReceivedFd stdout_writer, ReceivedFd stderr_writer, Identity stdout_identity,
                     Identity stderr_identity) noexcept;
    [[nodiscard]] static auto writable_identity(int descriptor) -> Result<Identity>;
    [[nodiscard]] auto stdout_descriptor() const noexcept -> int { return stdout_.get(); }
    [[nodiscard]] auto stderr_descriptor() const noexcept -> int { return stderr_.get(); }

    ReceivedFd stdout_;
    ReceivedFd stderr_;
    Identity stdout_identity_;
    Identity stderr_identity_;

    friend class Broker;
};

} // namespace omarchy::privilege
