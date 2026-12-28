// Host test: card-controlled lengths must never write past a buffer.
//
//   g++ -g -Wall -fsanitize=address,undefined -Icore/tests/stub -Icore/src
//     core/tests/emv_bounds_test.cpp core/src/EmvKernel.cpp
//     core/src/HexUtils.cpp -o /tmp/emv_bounds_test && /tmp/emv_bounds_test
//
// Inputs and outputs live on the heap at their exact size, so AddressSanitizer
// catches even a single byte read or written out of range.
#undef NDEBUG
#include "EmvKernel.h"
#include "HexUtils.h"
#include <assert.h>
#include <memory>
#include <stdio.h>
#include <string.h>
#include <vector>

typedef std::vector<uint8_t> Bytes;

static const uint8_t UN[4] = {0xDE, 0xAD, 0xBE, 0xEF};

// Builds the data for `dol` into a buffer of exactly `outSize` bytes. On
// failure, checks that no length is reported.
static bool build(const Bytes &dol, size_t outSize, Bytes &data) {
  std::unique_ptr<uint8_t[]> in(new uint8_t[dol.size()]);
  memcpy(in.get(), dol.data(), dol.size());
  std::unique_ptr<uint8_t[]> out(new uint8_t[outSize]);
  uint8_t outLen = 0xAA; // must be overwritten even on failure
  bool ok = EmvKernel::buildDolData(
      in.get(), (int)dol.size(), out.get(), outSize, outLen, 500,
      EmvKernel::TerminalProfile::mexicoOnlinePos(), UN, true);
  assert(outLen <= outSize);
  assert(ok || outLen == 0);
  data.assign(out.get(), out.get() + outLen);
  return ok;
}

static bool rejects(const Bytes &dol, size_t outSize) {
  Bytes data;
  return !build(dol, outSize, data);
}

static void testRejected() {
  // PDOL from the report: 9F37 (4) + unknown tag C1 asking for 200 bytes.
  assert(rejects({0x9F, 0x37, 0x04, 0xC1, 0xC8}, 127));
  // 9F02 declares 1 byte but 6 are written, with only 3 left.
  assert(rejects({0xC1, 0x3D, 0x9F, 0x02, 0x01}, 64));
  // Truncated descriptors: half a tag, or a tag without its length.
  assert(rejects({0x9F}, 127));
  assert(rejects({0x9F, 0x37}, 127));
  assert(rejects({0x95}, 127));
}

static void testValid() {
  Bytes data;

  // Expected bytes captured from the code before the bounds were added.
  assert(build({0x9F, 0x66, 4, 0x9F, 0x02, 6, 0x9F, 0x37, 4}, 127, data));
  assert(data ==
         Bytes({0x26, 0, 0, 0, 0, 0, 0, 0, 0x05, 0, 0xDE, 0xAD, 0xBE, 0xEF}));

  // CDOL1 asking for 66 bytes: fits in 127, must be refused in 64.
  const Bytes cdol = {0x9F, 0x02, 6,    0x9F, 0x03, 6,    0x9F, 0x1A,
                      2,    0x95, 5,    0x5F, 0x2A, 2,    0x9A, 3,
                      0x9C, 1,    0x9F, 0x37, 4,    0x9F, 0x35, 1,
                      0x9F, 0x45, 2,    0x9F, 0x4C, 8,    0x9F, 0x34,
                      3,    0x9F, 0x21, 3,    0x9F, 0x7C, 20};
  Bytes expected = {
      0, 0, 0, 0, 0x05, 0,    0,    0,    0,    0, 0,    0,    0x04, 0x84, 0,
      0, 0, 0, 0, 0x04, 0x84, 0x26, 0x06, 0x12, 0, 0xDE, 0xAD, 0xBE, 0xEF, 0x22,
      0, 0, 0, 0, 0,    0,    0,    0,    0,    0, 0x1F, 0,    0x02};
  expected.resize(66); // 9F21 and 9F7C are zero-filled
  assert(build(cdol, 127, data));
  assert(data == expected);
  assert(rejects(cdol, 64));

  // Exact fit: 58 + 6 = 64.
  assert(build({0xC1, 0x3A, 0x9F, 0x02, 6}, 64, data));
  assert(data.size() == 64);
}

static void testSweep() {
  Bytes data;
  for (int tag = 0; tag <= 0xFF; tag++)
    for (int len = 0; len <= 0xFF; len++)
      build({(uint8_t)tag, (uint8_t)len}, 127, data); // checks outLen <= 127
}

static void testToCompact() {
  const Bytes tlv(200, 0xAB);

  std::unique_ptr<char[]> track2(new char[82]); // same size as card.track2
  HexUtils::toCompact(tlv.data(), tlv.size(), track2.get(), 82);
  assert(strlen(track2.get()) == 80);

  std::unique_ptr<char[]> pan(new char[22]); // same size as card.pan
  HexUtils::toCompact(tlv.data(), tlv.size(), pan.get(), 22);
  assert(strcmp(pan.get(), "ABABABABABABABABABAB") == 0);
}

int main() {
  testRejected();
  testValid();
  testSweep();
  testToCompact();
  puts("emv_bounds_test: OK");
}
