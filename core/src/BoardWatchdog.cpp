/**
 * BomberCatCore - BoardWatchdog implementation.
 *
 * Distributed as-is; no warranty is given.
 */
#include "BoardWatchdog.h"

#include <Arduino.h>
#include <rtos/rtos.h>

extern "C" {
#include "hardware/structs/watchdog.h"
#include "hardware/watchdog.h"
}

namespace {

const uint32_t HEARTBEAT_MS = 1000;

// scratch[4] value the boot ROM's reset_usb_boot() leaves behind (see
// watchdog_reboot() in the pico-sdk).
const uint32_t REBOOT_PENDING_MAGIC = 0xb007c0d3;

volatile uint32_t g_lastAlive = 0; // 0 = stall detection not armed yet

bool stalled() {
  const uint32_t last = g_lastAlive;
  return last != 0 &&
         (int32_t)(millis() - last) > (int32_t)BoardWatchdog::STALL_MS;
}

void heartbeat() {
  for (;;) {
    // reset_usb_boot() (the 1200-bps touch) reboots through this same watchdog
    // with a 10 ms countdown: feeding it now would cancel the reboot.
    if (watchdog_hw->scratch[4] != REBOOT_PENDING_MAGIC && !stalled()) {
      watchdog_update();
    }
    delay(HEARTBEAT_MS);
  }
}

} // namespace

void BoardWatchdog::begin() {
  static rtos::Thread *thread = nullptr;
  if (thread != nullptr) {
    return;
  }
  // Same priority as loop(): RTX round-robins them, so a busy loop() cannot
  // starve the heartbeat.
  thread = new rtos::Thread(osPriorityNormal, 512, nullptr, "watchdog");
  // Only arm the hardware once something is there to feed it.
  if (thread->start(heartbeat) == osOK) {
    watchdog_enable(TIMEOUT_MS, true); // true: pause while a debugger halts
  }
}

void BoardWatchdog::alive() {
  g_lastAlive = millis() | 1; // never 0, the "not armed" value
}
