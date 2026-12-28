/**
 * BomberCatCore - BomberCatControl implementation.
 *
 * Distributed as-is; no warranty is given.
 */
#include "BomberCatControl.h"

#include <ctype.h>
#include <string.h>

#include "BoardWatchdog.h"

static const uint32_t IDENTIFY_DURATION_MS = 2000;
static const uint32_t IDENTIFY_PERIOD_MS = 150;

BomberCatControl::BomberCatControl(Stream &io, const char *fwVersion,
                                   const char *fwName)
    : _io(io), _fw(fwVersion), _name(fwName) {}

void BomberCatControl::begin() {
  BoardWatchdog::begin();
  _len = 0;
  _overflow = false;
  ok("bombercat ready");
}

void BomberCatControl::poll() {
  BoardWatchdog::alive();
  while (_io.available() > 0) {
    char c = (char)_io.read();
    if (c == '\n' || c == '\r') {
      if (_overflow) {
        err("line too long");
        _overflow = false;
        _len = 0;
        continue;
      }
      if (_len == 0) {
        continue; // ignore empty lines / bare CR-LF
      }
      _buf[_len] = '\0';
      // A long sketch command calls poll() again while it runs. Dispatch a copy
      // and release _buf first, or the next line would be appended to this one
      // and run the same command again.
      char line[LINE_MAX];
      memcpy(line, _buf, _len + 1);
      _len = 0;
      dispatch(line);
      continue;
    }
    if (_overflow) {
      continue; // still swallowing an over-long line
    }
    if (_len >= LINE_MAX - 1) {
      _overflow = true; // wait for the newline, then error out
      continue;
    }
    _buf[_len++] = c;
  }
  driveIdentify(); // advance an armed blink (no-op when idle / using callback)
}

static const char *hwErrorState() { return "hw-error"; }

void BomberCatControl::serveFault(const char *msg) {
  _cb = Callbacks(); // the sketch's own verbs need the hardware that failed
  _cb.state = hwErrorState;
  _io.println(msg);
  begin();
  for (;;) {
    poll();
    delay(1);
  }
}

// --- Response helpers ------------------------------------------------------

void BomberCatControl::ok() { _io.println("+OK"); }

void BomberCatControl::ok(const char *msg) {
  _io.print("+OK ");
  _io.println(msg);
}

void BomberCatControl::err(const char *msg) {
  _io.print("-ERR ");
  _io.println(msg);
}

void BomberCatControl::kv(const char *key, const char *value) {
  _io.print(':');
  _io.print(key);
  _io.print(' ');
  _io.println(value);
}

// --- Static reply builders (sketch-side line readers) -----------------------

void BomberCatControl::replyPing(Stream &io) { io.println("+OK bombercat"); }

void BomberCatControl::replyInfo(Stream &io, const char *fwVersion,
                                 const char *fwName, const char *state) {
  io.print(':');
  io.print("fw ");
  io.println(fwVersion);
  io.print(':');
  io.print("fw_name ");
  io.println(fwName);
  io.print(':');
  io.print("state ");
  io.println(state);
  io.println("+OK");
}

// --- Dispatch --------------------------------------------------------------

// Split the leading verb off `line`; returns a pointer to the remaining args
// (leading spaces skipped). Mutates `line` in place (null-terminates the verb).
static char *splitVerb(char *line) {
  char *p = line;
  while (*p && *p != ' ')
    p++;
  if (*p == '\0')
    return p;
  *p++ = '\0';
  while (*p == ' ')
    p++;
  return p;
}

// Case-insensitive verb match (the discovery handshake accepts "ping",
// "PING", "Ping", ... identically; only the three built-in verbs are folded
// here, never the sketch-provided command's own verb).
static bool verbIs(const char *verb, const char *canonical) {
  while (*verb && *canonical) {
    if (tolower((unsigned char)*verb) != tolower((unsigned char)*canonical))
      return false;
    verb++;
    canonical++;
  }
  return *verb == '\0' && *canonical == '\0';
}

void BomberCatControl::dispatch(char *line) {
  while (*line == ' ')
    line++;
  char *verb = line;
  char *args = splitVerb(line);

  if (verbIs(verb, "ping")) {
    replyPing(_io);
  } else if (verbIs(verb, "info")) {
    replyInfo(_io, _fw, _name, _cb.state != nullptr ? _cb.state() : "idle");
  } else if (verbIs(verb, "identify")) {
    if (_cb.identify != nullptr) {
      _cb.identify();
    } else {
      startIdentify();
    }
    ok();
  } else if (_inCommand) {
    err("busy"); // a sketch command is still running: only the built-ins nest
  } else {
    _inCommand = true;
    const bool handled = _cb.command != nullptr && _cb.command(verb, args);
    _inCommand = false;
    if (!handled) {
      _io.print("-ERR unknown command ");
      _io.println(verb);
    }
  }
}

// --- Built-in identify blink (LED_BUILTIN) ---------------------------------

void BomberCatControl::startIdentify() {
  pinMode(LED_BUILTIN, OUTPUT);
  _identifyUntil = millis() + IDENTIFY_DURATION_MS;
  if (_identifyUntil == 0)
    _identifyUntil = 1;     // 0 is the "idle" sentinel
  _identifyNext = millis(); // toggle on the next poll()
}

void BomberCatControl::driveIdentify() {
  if (_identifyUntil == 0)
    return; // not identifying, or using a sketch-provided callback
  if ((int32_t)(millis() - _identifyUntil) >= 0) {
    _identifyUntil = 0;
    _identifyLedOn = false;
    digitalWrite(LED_BUILTIN, LOW);
    return;
  }
  if ((int32_t)(millis() - _identifyNext) >= 0) {
    _identifyLedOn = !_identifyLedOn;
    digitalWrite(LED_BUILTIN, _identifyLedOn ? HIGH : LOW);
    _identifyNext = millis() + IDENTIFY_PERIOD_MS;
  }
}
