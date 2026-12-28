/**
 * BomberCatCore - NciActivation
 *
 * Bounds check for RF_INTF_ACTIVATED_NTF (0x61 0x05) before it reaches the
 * PN7150 library. RemoteDevice::setInfo() copies the UID, ATS, ATQB, ... into
 * fixed-size arrays using the lengths found in the frame, i.e. lengths chosen
 * by the card: an oversized one smashes the stack and hangs the board.
 *
 * Arduino-free so it can be tested on the host.
 *
 * Distributed as-is; no warranty is given.
 */
#ifndef BOMBERCAT_CORE_NCIACTIVATION_H
#define BOMBERCAT_CORE_NCIACTIVATION_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace NciActivation {

// Capacities of the arrays in the library's RemoteDevice.h.
static const uint8_t MAX_NFCID1 = 10;
static const uint8_t MAX_ATS = 20;
static const uint8_t MAX_SENSB = 12;
static const uint8_t MAX_ATTRIB = 17;
static const uint8_t MAX_SENSF = 18;

// True when all the bytes the frame header announces were really read. A read
// that the I2C bus cut short leaves stale bytes in the rest of the buffer.
inline bool frameComplete(const uint8_t *buf, size_t n) {
  return n >= 3 && n >= (size_t)buf[2] + 3;
}

// Make `buf` (capacity `cap`, `n` bytes received) safe for
// setInfo(&buf[10]). Returns false if the frame has to be dropped. An ATS or
// ATTRIB response that is too long is truncated instead, so the card is still
// detected.
inline bool sanitize(uint8_t *buf, size_t n, size_t cap) {
  if (n > cap || n < 10 || !frameComplete(buf, n)) {
    return false;
  }
  // setInfo() may look a byte past the end (e.g. a tag without SEL_RES): make
  // sure it finds a zero length there, not leftovers.
  memset(buf + n, 0, cap - n);

  uint8_t *p = buf + 10;
  switch (buf[6]) {
  case 0x00: { // NFC-A: SENS_RES(2) len NFCID1 len SEL_RES ... len ATS
    if (p[2] > MAX_NFCID1) {
      return false;
    }
    const size_t act = 3 + p[2] + 5; // activation parameters length
    if (p[act] != 0 && p[act + 1] > MAX_ATS) {
      p[act + 1] = MAX_ATS;
    }
    return true;
  }
  case 0x01: { // NFC-B: len SENSB_RES ... len ATTRIB
    if (p[0] > MAX_SENSB) {
      return false;
    }
    const size_t act = p[0] + 4;
    if (p[act] != 0 && p[act + 1] > MAX_ATTRIB) {
      p[act + 1] = MAX_ATTRIB;
    }
    return true;
  }
  case 0x02: // NFC-F: bitrate len SENSF_RES
    return p[1] <= MAX_SENSF;
  default: // NFC-V is fixed-size; the other modes are not parsed
    return true;
  }
}

} // namespace NciActivation

#endif // BOMBERCAT_CORE_NCIACTIVATION_H
