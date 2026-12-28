#include "EmvKernel.h"
#include <string.h>

namespace EmvKernel {

TerminalProfile TerminalProfile::mexicoOnlinePos() {
  // Mirrors EMVyBomberCat's original constants (Mexico, attended online POS).
  // TTQ byte1 0x26: Online-req|CVM-not-req, bit5=0 so the issuer does not
  // reject for "CVM required but not performed".
  TerminalProfile tp = {
      {0x04, 0x84},       // country
      {0x04, 0x84},       // currency
      0x22,               // type
      {0, 0, 0, 0, 0},    // tvr
      0x00,               // txnType
      {0x26, 0, 0, 0},    // ttq
      {0x1F, 0x00, 0x02}, // cvmResults
      "260612",           // txnDate (YYMMDD)
  };
  return tp;
}

uint8_t *tlvFind(uint8_t *buf, int bufLen, uint16_t tag, int *outLen) {
  int i = 0;
  while (i < bufLen - 1) {
    uint16_t t;
    int tagBytes;
    if ((buf[i] & 0x1F) == 0x1F) {
      if (i + 1 >= bufLen)
        break;
      t = ((uint16_t)buf[i] << 8) | buf[i + 1];
      tagBytes = 2;
    } else {
      t = buf[i];
      tagBytes = 1;
    }
    bool constr = (buf[i] & 0x20) != 0;
    i += tagBytes;
    if (i >= bufLen)
      break;
    int vlen;
    if (buf[i] & 0x80) {
      int nb = buf[i] & 0x7F;
      if (nb > 2 || i + nb >= bufLen)
        break;
      vlen = 0;
      for (int j = 0; j < nb; j++)
        vlen = (vlen << 8) | buf[i + 1 + j];
      i += 1 + nb;
    } else {
      vlen = buf[i++];
    }
    if (i + vlen > bufLen)
      break;
    if (t == tag) {
      if (outLen)
        *outLen = vlen;
      return buf + i;
    }
    if (constr) {
      int cl = 0;
      uint8_t *f = tlvFind(buf + i, vlen, tag, &cl);
      if (f) {
        if (outLen)
          *outLen = cl;
        return f;
      }
    }
    i += vlen;
  }
  return NULL;
}

void encodeAmount(uint64_t cents, uint8_t *out6) {
  // EMV tag 9F02 "Amount, Authorised" es formato n12: 6 bytes en BCD
  // empaquetado (dos dígitos decimales por byte), NO binario. Ej.: 500 →
  // 00 00 00 00 05 00.
  //
  // Antes esto codificaba en binario (500 → 00 00 00 00 01 F4). Visa qVSDC
  // nunca lo delata porque su criptograma llega directo en la respuesta al GPO
  // y la tarjeta no corre gestión de riesgo sobre el monto; pero Mastercard
  // M/Chip sí interpreta 9F02 como BCD durante su Card Risk Management en el
  // GENERATE AC — un monto en binario contiene nibbles inválidos (A–F).
  //
  // Ésta fue la causa raíz confirmada en hardware (2026-09-22) del SW=6985 que
  // hacía fallar `bombercat emvy read` con Mastercard mientras Visa funcionaba:
  // con el monto en BCD la tarjeta acepta el GENERATE AC y devuelve
  // ARQC/ATC/IAD reales.
  for (int i = 5; i >= 0; i--) {
    uint8_t lo = (uint8_t)(cents % 10);
    cents /= 10;
    uint8_t hi = (uint8_t)(cents % 10);
    cents /= 10;
    out6[i] = (uint8_t)((hi << 4) | lo);
  }
}

bool buildDolData(const uint8_t *dol, int dolLen, uint8_t *out, size_t outSize,
                  uint8_t &outLen, uint64_t amountCents,
                  const TerminalProfile &tp, const uint8_t un[4], bool isVisa) {
  outLen = 0;
  uint8_t amtBytes[6];
  encodeAmount(amountCents, amtBytes);
  uint8_t dateBcd[3];
  for (int j = 0; j < 3; j++)
    dateBcd[j] = (uint8_t)(((tp.txnDate[j * 2] - '0') << 4) |
                           (tp.txnDate[j * 2 + 1] - '0'));

  size_t used = 0;
  int i = 0;
  while (i < dolLen) {
    uint16_t tag = dol[i++];
    if ((tag & 0x1F) == 0x1F) {
      if (i >= dolLen)
        return false;
      tag = (uint16_t)((tag << 8) | dol[i++]);
    }
    if (i >= dolLen)
      return false;
    size_t n = dol[i++];          // width the card asks for
    const uint8_t *src = nullptr; // nullptr => zero-fill
    // Known tags are written at their own fixed width, whatever the card asks.
    switch (tag) {
    case 0x9F02:
      src = amtBytes;
      n = sizeof(amtBytes);
      break;
    case 0x9F1A:
      src = tp.country;
      n = sizeof(tp.country);
      break;
    case 0x95:
      src = tp.tvr;
      n = sizeof(tp.tvr);
      break;
    case 0x5F2A:
      src = tp.currency;
      n = sizeof(tp.currency);
      break;
    case 0x9A:
      src = dateBcd;
      n = sizeof(dateBcd);
      break;
    case 0x9C:
      src = &tp.txnType;
      n = 1;
      break;
    case 0x9F37:
      src = un;
      n = 4;
      break;
    case 0x9F34:
      src = tp.cvmResults;
      n = sizeof(tp.cvmResults);
      break;
    case 0x9F35:
      src = &tp.type;
      n = 1;
      break;
    case 0x9F66:
      src = isVisa ? tp.ttq : nullptr;
      n = sizeof(tp.ttq);
      break;
    }
    // Compare the bytes about to be written, not the length the card declared.
    if (n > outSize - used)
      return false;
    if (src)
      memcpy(out + used, src, n);
    else
      memset(out + used, 0, n);
    used += n;
  }
  outLen = (uint8_t)used;
  return true;
}

} // namespace EmvKernel
