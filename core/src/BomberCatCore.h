/**
 * BomberCatCore - umbrella header
 *
 * Single include that pulls in the reusable BomberCat relay building blocks.
 * Sketches may include this or the individual module headers directly.
 *
 * Modules present (docs/NFCGATE_PLAN.md Fases 2-6):
 *   - Log        : level-gated logging over a Stream
 *   - HexUtils   : hex formatting helpers
 *   - NfcController : PN7150 wrapper (reader / emulation)
 *   - ConfigStore   : persistent WiFi + NFCGate relay config (TDBStore)
 *   - NfcGateCodec  : NFCData/ServerData framing (Arduino-free, host-testable)
 *   - NfcGateLink   : TCP transport to nfcgate-server over an Arduino Client
 *   - RelayEngine   : NfcController + NfcGateLink glue (session handshake +
 *                     READER- and CARD-role relay loops)
 *   - SerialControl : line-based control REPL for the Python CLI (config/run/
 *                     status over USB-serial; no APDUs on the wire)
 *   - MagStripe   : MagSpoof F2F magnetic-stripe emulation engine (classic /
 *                   forward-only waveforms), shared by the MagSpoof sketches
 *   - TagReader   : PN7150 tag helpers (hexCompact / protocolName /
 *                   emitTagEvent) shared by the tag/reader sketches
 *   - EmvKernel  : pure EMV L2 contactless codec (BER-TLV search, amount
 *                  encoding, DOL builder), transport-independent
 *
 * Distributed as-is; no warranty is given.
 */
#ifndef BOMBERCAT_CORE_H
#define BOMBERCAT_CORE_H

#include "BoardWatchdog.h"
#include "ConfigStore.h"
#include "EmvKernel.h"
#include "GpioUtils.h"
#include "HexUtils.h"
#include "Log.h"
#include "MagStripe.h"
#include "NfcController.h"
#include "NfcGateLink.h"
#include "RelayEngine.h"
#include "SerialControl.h"
#include "TagReader.h"
#include "WiFiConnect.h"

// NfcGateLink.h pulls in NfcGateCodec.h, which exposes the vendored NFCGate
// protobuf types (NFCData / ServerData) generated along with short
// aliases (NfcData / ServerData / NfcSource / NfcOpcode).

#endif // BOMBERCAT_CORE_H
