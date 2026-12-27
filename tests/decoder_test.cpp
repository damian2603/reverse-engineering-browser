#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "reb/decoder.hpp"

// The zlib-backed transforms, exercised through reb_decoder so every
// build route proves its zlib: the system library on POSIX and the
// pinned fetched static library on Windows. The Makefile gate covers
// the decoder's full contract through the wire/magic checks; this test
// is the CMake route's proof that zlib linked and round-trips.

namespace {

std::vector<std::uint8_t> Bytes(const std::string& text) {
  return {text.begin(), text.end()};
}

bool RoundTrips(reb::DecoderOperation compress, reb::DecoderOperation decompress,
                const std::vector<std::uint8_t>& input) {
  const reb::DecoderResult packed = reb::TransformBytes(compress, input);
  if (packed.status != reb::DecoderStatus::kOk || packed.output.empty()) {
    std::cerr << reb::DecoderOperationName(compress) << " failed: " << packed.error << '\n';
    return false;
  }
  const reb::DecoderResult unpacked = reb::TransformBytes(decompress, packed.output);
  if (unpacked.status != reb::DecoderStatus::kOk || unpacked.output != input) {
    std::cerr << reb::DecoderOperationName(decompress) << " did not round-trip: "
              << unpacked.error << '\n';
    return false;
  }
  return true;
}

bool Refuses(reb::DecoderOperation decompress, const std::vector<std::uint8_t>& input) {
  const reb::DecoderResult result = reb::TransformBytes(decompress, input);
  if (result.status == reb::DecoderStatus::kOk) {
    std::cerr << reb::DecoderOperationName(decompress) << " accepted malformed input\n";
    return false;
  }
  return true;
}

}  // namespace

int main() {
  // Repetitive and incompressible inputs, plus the empty edge: a
  // compressor that only handles one shape must not pass.
  std::vector<std::uint8_t> repetitive;
  for (int i = 0; i < 4096; ++i) {
    repetitive.push_back(static_cast<std::uint8_t>('a' + (i % 7)));
  }
  std::vector<std::uint8_t> varied;
  for (int i = 0; i < 4096; ++i) {
    varied.push_back(static_cast<std::uint8_t>((i * 167 + 13) & 0xff));
  }
  const std::vector<std::vector<std::uint8_t>> inputs = {
      Bytes(""), Bytes("hello decoder"), repetitive, varied};

  bool ok = true;
  for (const auto& input : inputs) {
    ok = RoundTrips(reb::DecoderOperation::kGzipCompress,
                    reb::DecoderOperation::kGzipDecompress, input) &&
         ok;
    ok = RoundTrips(reb::DecoderOperation::kZlibCompress,
                    reb::DecoderOperation::kZlibDecompress, input) &&
         ok;
    ok = RoundTrips(reb::DecoderOperation::kDeflateCompress,
                    reb::DecoderOperation::kDeflateDecompress, input) &&
         ok;
  }

  // Malformed and truncated streams are refused, never partially
  // decoded into a success.
  const std::vector<std::uint8_t> garbage = Bytes("not a compressed stream at all");
  ok = Refuses(reb::DecoderOperation::kGzipDecompress, garbage) && ok;
  ok = Refuses(reb::DecoderOperation::kZlibDecompress, garbage) && ok;
  ok = Refuses(reb::DecoderOperation::kDeflateDecompress, garbage) && ok;
  const reb::DecoderResult packed =
      reb::TransformBytes(reb::DecoderOperation::kZlibCompress, repetitive);
  if (packed.status != reb::DecoderStatus::kOk || packed.output.size() < 4) {
    std::cerr << "zlib-compress failed before the truncation check\n";
    return 1;
  }
  const std::vector<std::uint8_t> truncated(packed.output.begin(),
                                            packed.output.end() - 2);
  ok = Refuses(reb::DecoderOperation::kZlibDecompress, truncated) && ok;

  return ok ? 0 : 1;
}
