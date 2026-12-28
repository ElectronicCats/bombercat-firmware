/**
 * BomberCatCore - BomberCatControl
 *
 * A lightweight, standalone control REPL over a Stream (USB-serial) for the
 * "simple" BomberCat firmwares (DetectTags, magspoof, WiFiWebServer, ...) that
 * do NOT use the relay stack. It implements only the minimal subset of the
 * BomberCat serial protocol the host CLI (bombercat-tools) needs to discover
 * and identify a board:
 *
 *   ping      -> +OK bombercat            (auto-detection / handshake)
 *   info      -> :fw :fw_name :state +OK (bombercat device info / status)
 *   identify  -> +OK  (+ LED blink)       (bombercat identify)
 *   <other>   -> dispatched to the sketch-provided Callbacks::command hook, if
 *                any (the sketch must emit its own +OK/-ERR terminator); if the
 *                hook is null or returns false, -ERR unknown command <verb>
 *
 * ping/info/identify are matched case-insensitively ("ping"/"PING"/"Ping" all
 * hit the same branch); the verb handed to Callbacks::command is NOT case-
 * folded, so a sketch's own verbs keep whatever casing the caller sent.
 *
 * Unlike core/src/SerialControl.h this class has NO dependency on ConfigStore /
 * RelayEngine / NfcGateLink, so any sketch can add it without pulling in the
 * relay stack. NFCGate keeps using the full SerialControl; this is the small
 * sibling for everything else.
 *
 * Wire protocol (same leading-marker convention as SerialControl): a datum is
 * ":<key> <value>", a command terminates with "+OK [text]" or "-ERR <text>",
 * and any line NOT starting with ':' '+' or '-' is log noise the CLI ignores —
 * which is why adding this REPL does not disturb a firmware's existing serial
 * output.
 *
 * Distributed as-is; no warranty is given.
 */
#ifndef BOMBERCAT_CORE_BOMBERCATCONTROL_H
#define BOMBERCAT_CORE_BOMBERCATCONTROL_H

#include <Arduino.h>

class BomberCatControl {
public:
  // Optional hooks the sketch provides. All may be null.
  struct Callbacks {
    // Start a short visual identification (LED blink) so the user can match a
    // CLI device ID to a board on the desk. If null, BomberCatControl blinks
    // LED_BUILTIN itself. Must return promptly; the blink is driven from
    // poll().
    void (*identify)() = nullptr;
    // Control-plane state name reported by `info` ("idle"|"running"|...). If
    // null, `info` reports "idle".
    const char *(*state)() = nullptr;
    // Verbo no reconocido por el REPL base. El sketch responde por su cuenta
    // (debe emitir SU PROPIO terminador +OK/-ERR) y devuelve true.
    // Devolver false -> el REPL emite "-ERR unknown command".
    // Si el comando es largo puede llamar a poll() mientras espera: ahí solo se
    // atienden ping/info/identify; cualquier otro verbo recibe "-ERR busy".
    bool (*command)(const char *verb, char *args) = nullptr;
  };

  // `io` must outlive the control object (typically a global in the sketch).
  // `fwVersion` and `fwName` are reported by `info` (e.g. "1.0.0",
  // "DetectTags").
  BomberCatControl(Stream &io, const char *fwVersion, const char *fwName);

  void setCallbacks(const Callbacks &cb) { _cb = cb; }

  // Announce readiness so the CLI can sync (prints "+OK bombercat ready").
  void begin();

  // Read available bytes, dispatch each complete line and advance an armed
  // identify blink. Call once per loop(); never blocks.
  void poll();

  // For a setup() that cannot go on (e.g. the PN7150 does not answer): print
  // `msg` and keep serving ping/info/identify forever, with `info` reporting
  // state "hw-error". Use it instead of `while (1);`, which leaves the host
  // with a board that looks dead. Never returns.
  void serveFault(const char *msg);

  // --- Public reply helpers -------------------------------------------------
  //
  // The +OK/-ERR/":key value" formatting the built-in verbs (and every
  // sketch-provided command hook) must emit. These were private and got
  // re-implemented verbatim in the sketches (e.g. MifareClassic); exposing
  // them keeps BomberCatControl as the single source of truth for the wire
  // format.
  void ok();
  void ok(const char *msg);
  void err(const char *msg);
  void kv(const char *key, const char *value);

  // Static reply builders for sketches that keep their own line reader (e.g.
  // the legacy SerialCommand-based relay sketches) and therefore cannot mount
  // this REPL. They emit exactly the same bytes as the `ping` / `info`
  // built-ins above; `identify` stays sketch-side because its blink policy
  // (blocking vs. poll-driven) is a sketch decision.
  static void replyPing(Stream &io);
  static void replyInfo(Stream &io, const char *fwVersion, const char *fwName,
                        const char *state);

private:
  void dispatch(char *line);

  // Built-in identify blink (used when no identify callback is supplied).
  void startIdentify();
  void driveIdentify();

  Stream &_io;
  const char *_fw;
  const char *_name;
  Callbacks _cb;

  static const size_t LINE_MAX = 192;
  char _buf[LINE_MAX];
  size_t _len = 0;
  bool _overflow = false;
  bool _inCommand = false; // inside Callbacks::command

  uint32_t _identifyUntil = 0; // 0 = not identifying
  uint32_t _identifyNext = 0;  // next LED toggle (millis)
  bool _identifyLedOn = false;
};

#endif // BOMBERCAT_CORE_BOMBERCATCONTROL_H
