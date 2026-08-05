/*
 * crsf-schema: serve the flight controller's own schema and its values over MSP.
 *
 * This file is part of Rotorflight. It is licensed GPL-3.0-or-later, like the
 * firmware it patches.
 *
 * Six commands. Two are read-only and describe the aircraft:
 * MSP2_SCHEMA_HELLO and MSP2_SCHEMA_CHUNK advertise a blob linked into flash at
 * build time and serve arbitrary byte ranges of it.
 *
 * The other four are the value protocol, and they write configuration:
 * MSP2_SCHEMA_VALUE_READ, MSP2_SCHEMA_VALUE_WRITE, MSP2_SCHEMA_COMMIT and
 * MSP2_SCHEMA_WRITE_STATUS. Everything about that half is deliberately more
 * conservative than the read-only half — see the top of crsf_schema.c for what
 * "conservative" means here in practice.
 *
 * Nothing in this file runs outside an MSP request, allocates, or touches the
 * control loop. The one exception is MSP2_SCHEMA_COMMIT, which writes EEPROM
 * through the firmware's own save path and is refused while armed for exactly
 * that reason.
 *
 * See https://github.com/hoverup/crsf-schema — spec/20-transport.md and
 * spec/30-value-protocol.md.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "common/streambuf.h"
#include "msp/msp.h"

/*
 * Provisional MSP2 command ids. Not allocated by any upstream registry; see
 * spec/20-transport.md §2. They sit in an otherwise unused block.
 */
#define MSP2_SCHEMA_HELLO         0x3E00
#define MSP2_SCHEMA_CHUNK         0x3E01
#define MSP2_SCHEMA_DYNAMIC       0x3E02
#define MSP2_SCHEMA_VALUE_READ    0x3E10
#define MSP2_SCHEMA_VALUE_WRITE   0x3E11
#define MSP2_SCHEMA_COMMIT        0x3E12
#define MSP2_SCHEMA_WRITE_STATUS  0x3E13

/* Protocol version implemented here. */
#define CRSF_SCHEMA_PROTOCOL_MAJOR  1
#define CRSF_SCHEMA_PROTOCOL_MINOR  0

/*
 * Capabilities advertised by HELLO — spec/20-transport.md §3.
 *
 * BATCH_READ | BATCH_WRITE | COMMIT | WRITE_STATUS | DYNAMIC.
 *
 * A client checks this byte rather than probing, so a bit set here is a promise
 * that the command answers — which is why DYNAMIC was absent until the handler
 * existed rather than advertised optimistically.
 */
#define CRSF_SCHEMA_CAPS  0x1F

/*
 * Dynamic descriptor record tags — spec/40-dynamic-descriptor.md §2.
 *
 * ACTIVE_SENSORS and PARAM_UNAVAILABLE are absent from this build, and
 * deliberately so rather than as an oversight: this firmware emits no SENSORS
 * section and sets DYNAMIC_AVAILABILITY on no parameter, so either record would
 * be a claim about state that has no source. §2 lets a device omit a record;
 * it does not let one invent it.
 */
#define CRSF_SCHEMA_DYN_ACTIVE_SENSORS     0x01
#define CRSF_SCHEMA_DYN_PROFILE_NAMES      0x02
#define CRSF_SCHEMA_DYN_ARMING_STATE       0x03
#define CRSF_SCHEMA_DYN_ACTIVE_PROFILE     0x04
#define CRSF_SCHEMA_DYN_PARAM_UNAVAILABLE  0x05

/* spec/40 §2.3. `state` bits. */
#define CRSF_SCHEMA_ARMED             0x01
#define CRSF_SCHEMA_ARMING_DISABLED   0x02

/* spec/40 §2.2 / spec/10 §12: MODES record kinds. */
#define CRSF_SCHEMA_PROFILE_KIND_PID   1
#define CRSF_SCHEMA_PROFILE_KIND_RATE  2

/* The descriptor's revision, also reported by HELLO so a client can poll the
 * cheap handshake and re-read the descriptor only when this moves. */
uint16_t crsfSchemaDynamicRevision(void);

/* Call when anything in the descriptor changes — but NOT on arming, which
 * would churn it on every flight. See spec/40 §1 and the note in the .c. */
void crsfSchemaDynamicChanged(void);

/*
 * Largest chunk payload served.
 *
 * Not a round number, deliberately. Over a CRSF link this response is split
 * into 58-byte telemetry frames, and telemetry is rationed by slots rather than
 * by bytes: a frame costs (bytes + 9) / 5 slots plus a flat 2 whether it is
 * full or carries one byte. So a reply that overruns a frame boundary by a
 * single byte pays a whole extra frame for it.
 *
 * With the 7 bytes of chunk header, 216 makes the reply exactly four full
 * frames. 64 made it one full frame and one nearly empty one, which measured
 * 2.56 payload bytes per slot against 3.37 here — a third of the transfer time
 * given away to padding.
 *
 * The ceiling is MSP_TLM_OUTBUF_SIZE (MSP_PORT_OUTBUF_SIZE_MIN, 320), which
 * 216 + 7 leaves comfortable room inside. The next boundary up, 273, buys
 * under a second on a 7 kB blob and spends most of that headroom.
 */
#define CRSF_SCHEMA_MAX_CHUNK  216

/*
 * How much of a value acknowledgement this firmware will produce, in bytes.
 *
 * 58 is CRSF_FRAME_TX_MSP_FRAME_SIZE: one downlink telemetry frame. The same
 * slot accounting that chose CRSF_SCHEMA_MAX_CHUNK applies in miniature here —
 * an acknowledgement that overruns a frame boundary by one byte pays for a
 * whole extra frame, and unlike a bulk transfer there is nothing to amortise it
 * against, because a value round trip is one request and one reply.
 *
 * A write of eight u16 parameters acknowledges in 4 + 8*(4+2) = 52 bytes, which
 * is one frame with room for the MSP-over-telemetry header. That is the batch
 * size this number is chosen around.
 *
 * It is also the size of one sequence-cache slot, so it is what the idempotency
 * guarantee in spec/30-value-protocol.md §5 costs in RAM. See
 * crsfSchemaSeqCache in crsf_schema.c.
 */
#define CRSF_SCHEMA_MAX_ACK_LEN  58

/*
 * Parameters per request.
 *
 * Both are the client's own defaults for a device advertising BATCH_READ and
 * BATCH_WRITE, so a well-behaved client never trips either.
 *
 * Uplink is the interesting direction. A radio's CRSF frame carries about 58
 * bytes of MSP payload — EdgeTX's TELEMETRY_OUTPUT_BUFFER_SIZE is 64, less the
 * frame header and the two CRSF address bytes — so a write of eight u16
 * parameters (4 + 8*(3+2) = 44 bytes) is one frame, and a read of eight ids
 * (1 + 8*2 = 17 bytes) is comfortably one.
 *
 * That is more headroom than Rotorflight's own CRSF_FRAME_RX_MSP_FRAME_SIZE
 * suggests. The 8 there is the ExpressLRS over-the-air MSP packet, which is a
 * chunking layer underneath this one: handleCrsfMspFrameBuffer reassembles the
 * chunks and discards the whole request on a sequence gap. So the request size
 * is not capped at 8 bytes, but every additional chunk is another packet that
 * has to arrive, which is the reason to keep requests small even though nothing
 * forces it.
 *
 * Neither limit is advertised. The protocol has no field for it, which is a gap
 * worth noting: a client discovers them by being refused.
 */
#define CRSF_SCHEMA_MAX_READ_BATCH   8
#define CRSF_SCHEMA_MAX_WRITE_BATCH  8

/*
 * Responses retained for replay, and their kinds.
 *
 * spec/30-value-protocol.md §5 requires at least four, across both writes and
 * commits, so that a client retrying a timed-out operation with the same
 * sequence number gets the original answer back rather than applying it twice.
 * Four is the minimum and four is what this is: each slot costs
 * CRSF_SCHEMA_MAX_ACK_LEN bytes of RAM and an F405 build is already tight.
 */
#define CRSF_SCHEMA_SEQ_SLOTS  4

#define CRSF_SCHEMA_STATUS_UNKNOWN_SEQ  0
#define CRSF_SCHEMA_STATUS_WRITE        1
#define CRSF_SCHEMA_STATUS_COMMIT       2

/*
 * One schema parameter, bound to one entry of the firmware's own valueTable[].
 *
 * Generated, alongside the blob, from the same settings dump the blob was built
 * from — see tools/gen-blob-c.ts. It exists because the firmware never parses
 * the blob: the blob is bytes to be served, and this is the part of it the
 * value protocol has to act on.
 *
 * `valueIndex` is an index into valueTable[]. That is only meaningful because
 * the extractor reads the *preprocessed* settings.c for this exact target, so
 * the nth setting it dumped is the nth entry the compiler will emit. `nameHash`
 * is the check on that assumption: it is a hash of the CLI name this entry was
 * generated for, compared at runtime against valueTable[valueIndex].name. A
 * mismatch means the map and the table have drifted, and the parameter is
 * reported as unknown rather than written to whatever now lives at that index.
 * Writing configuration to the wrong setting is the failure this guards.
 *
 * `min` and `max` are the schema's range, which is not always the table's: the
 * annotation layer may narrow it, and gov_headspeed is 0..4000 in the schema
 * against 0..50000 in valueTable. The device enforces the range it published
 * (invariant I6), so the write path clamps to the intersection of the two.
 * They are stored signed; for a VAR_UINT32 setting they are the u32 value
 * reinterpreted, because no single 32-bit type holds both ends of every range
 * settings.c can express.
 */
typedef struct crsfSchemaParam_s {
    uint16_t paramId;
    uint16_t valueIndex;
    uint16_t nameHash;
    uint8_t  safetyClass;   /* spec/registry/safety-classes.md */
    uint8_t  flags;         /* CRSF_SCHEMA_PARAM_* */
    int32_t  min;
    int32_t  max;
} crsfSchemaParam_t;

#define CRSF_SCHEMA_PARAM_READONLY  0x01

/* spec/registry/safety-classes.md. Only FIELD may be written while armed. */
#define CRSF_SCHEMA_SAFETY_FIELD  0

/* The blob, generated at build time from the settings tables. */
extern const uint8_t crsfSchemaBlob[];
extern const uint32_t crsfSchemaBlobSize;

/* The parameter map, generated from the same dump, sorted by paramId. */
extern const crsfSchemaParam_t crsfSchemaParamMap[];
extern const uint16_t crsfSchemaParamMapCount;

/*
 * Handles a crsf-schema MSP command.
 *
 * Returns MSP_RESULT_CMD_UNKNOWN when cmdMSP is not one of ours, leaving dst
 * untouched so the caller carries on down its dispatch chain. That is the same
 * contract mspFcProcessOutCommandWithArg already uses, so wiring this in is a
 * single line.
 */
mspResult_e crsfSchemaProcessCommand(int16_t cmdMSP, sbuf_t *src, sbuf_t *dst);
