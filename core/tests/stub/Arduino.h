// Minimal host stand-in for <Arduino.h>: only what HexUtils needs to compile.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string>

#define HEX 16

struct String : std::string {
  String(const char *s = "") : std::string(s) {}
  String(uint8_t v, int) {
    const char *digits = "0123456789abcdef";
    if (v > 0x0F)
      push_back(digits[v >> 4]);
    push_back(digits[v & 0x0F]);
  }
};

struct Print {
  void print(char) {}
  void print(const char *) {}
  void print(uint8_t, int) {}
};
