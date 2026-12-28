/**
 * BomberCatCore - BoardWatchdog
 *
 * Last-resort recovery, so a hung board comes back by itself instead of
 * needing a power cycle. It covers two different hangs:
 *
 *   1. Fatal fault. mbed's error handler masks interrupts and blinks the LED
 *      forever, so USB dies too: no REPL and no 1200-bps touch. The heartbeat
 *      thread stops with it and the hardware watchdog resets the chip after
 *      TIMEOUT_MS.
 *   2. Stuck loop(). Interrupts still run but nobody services the REPL (e.g.
 *      an I2C read waiting on a wedged bus - Wire has no timeout). If nothing
 *      calls alive() for STALL_MS the heartbeat stops feeding on purpose.
 *
 * BomberCatControl and SerialControl arm it in begin() and call alive() from
 * poll(); NfcController calls alive() too, so long card operations that do not
 * poll the REPL are not mistaken for a hang.
 *
 * Distributed as-is; no warranty is given.
 */
#ifndef BOMBERCAT_CORE_BOARDWATCHDOG_H
#define BOMBERCAT_CORE_BOARDWATCHDOG_H

#include <stdint.h>

namespace BoardWatchdog {

// The RP2040 watchdog tops out at ~8.3 s.
static const uint32_t TIMEOUT_MS = 8000;

// Must outlast the longest legitimate gap between two alive() calls: a blocking
// WiFi.begin() alone is allowed 50 s, plus a broker connect in the same loop().
static const uint32_t STALL_MS = 120000;

// Start the watchdog and its heartbeat thread. Safe to call more than once.
void begin();

// "The sketch is making progress". Stall detection starts at the first call, so
// a sketch that only calls begin() still gets the fatal-fault recovery.
void alive();

} // namespace BoardWatchdog

#endif // BOMBERCAT_CORE_BOARDWATCHDOG_H
