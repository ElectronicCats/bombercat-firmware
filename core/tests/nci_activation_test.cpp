// Host test for NciActivation: whatever the card sends, setInfo() must never be
// handed a length bigger than its arrays.
//
//   g++ -g -Wall -fsanitize=address,undefined -Icore/src
//       core/tests/nci_activation_test.cpp -o t && ./t
//
// With -DWITH_PN7150_LIB (plus the library's src/ as include path and its
// RemoteDevice.cpp) every accepted frame also goes through the real setInfo().
#include "NciActivation.h"

#include <cstdio>
#include <cstdlib>

#ifdef WITH_PN7150_LIB
#include "RemoteDevice.h"
#endif

#define CHECK(c)                                                               \
  do {                                                                         \
    if (!(c)) {                                                                \
      printf("FAIL line %d: %s\n", __LINE__, #c);                              \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

static const size_t CAP = 258; // MAX_NCI_FRAME_SIZE
static uint8_t buf[CAP];

// Build an activation frame with `len` parameter bytes; returns its size.
static size_t frame(uint8_t tech, const uint8_t *params, size_t len) {
  memset(buf, 0xEE, sizeof(buf)); // stale bytes, as on the real stack
  const uint8_t head[10] = {0x61, 0x05, (uint8_t)(7 + len), 1, 2, 4, tech,
                            255,  1,    (uint8_t)len};
  memcpy(buf, head, sizeof(head));
  memcpy(buf + 10, params, len);
  return 10 + len;
}

static bool feed(size_t n) {
  if (!NciActivation::sanitize(buf, n, CAP))
    return false;
#ifdef WITH_PN7150_LIB
  static RemoteDevice dev;
  RfIntf_t rf; // on the stack, as in waitForTag()
  memset(&rf, 0, sizeof(rf));
  dev.setModeTech(buf[6]);
  dev.setInfo(&rf, &buf[10]);
#endif
  return true;
}

int main() {
  // ISO-DEP card, 4-byte UID, 5-byte ATS: accepted and left untouched.
  const uint8_t good[] = {4, 0, 4, 1, 2,    3,    4,    1,    0x20, 0,
                          0, 0, 6, 5, 0x78, 0x80, 0x70, 0x02, 0};
  // SEL_RES at 8, then mode/tx/rx at 9..11, activation length at 12, ATS at 13.
  size_t n = frame(0x00, good, sizeof(good));
  CHECK(feed(n));
  CHECK(memcmp(buf + 10, good, sizeof(good)) == 0);

  // The same frame cut short by the I2C bus: dropped at every length.
  for (size_t cut = 0; cut < n; cut++) {
    frame(0x00, good, sizeof(good));
    CHECK(!feed(cut));
  }

  // 60-byte ATS (the overflow seen in the library): truncated to its array.
  uint8_t big[13 + 1 + 60] = {4, 0, 4, 1, 2, 3, 4, 1, 0x20, 0, 0, 0, 61, 60};
  n = frame(0x00, big, sizeof(big));
  CHECK(feed(n));
  CHECK(buf[10 + 13] == NciActivation::MAX_ATS);

  // 11-byte UID, 13-byte SENSB_RES, 19-byte SENSF_RES: dropped.
  const uint8_t uid[40] = {4, 0, 11};
  CHECK(!feed(frame(0x00, uid, sizeof(uid))));
  const uint8_t sensb[40] = {13};
  CHECK(!feed(frame(0x01, sensb, sizeof(sensb))));
  const uint8_t sensf[40] = {1, 19};
  CHECK(!feed(frame(0x02, sensf, sizeof(sensf))));

  // Type 1 tag: no UID and no SEL_RES. setInfo() looks one byte past the end.
  const uint8_t t1t[] = {0, 0x0C, 0, 0, 0, 0, 0, 0};
  CHECK(feed(frame(0x00, t1t, sizeof(t1t))));

  // Random frames: no accepted one may overflow anything (ASan checks it).
  srand(1);
  int accepted = 0;
  for (int i = 0; i < 300000; i++) {
    uint8_t p[248];
    const size_t len = rand() % (sizeof(p) + 1);
    for (size_t j = 0; j < len; j++)
      p[j] = (rand() & 1) ? rand() % 24 : rand();
    const uint8_t techs[] = {0, 1, 2, 6};
    accepted += feed(frame(techs[rand() % 4], p, len));
  }
  CHECK(accepted > 0);
  printf("OK (%d random frames accepted)\n", accepted);
  return 0;
}
