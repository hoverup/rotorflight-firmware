/*
 * crsf-schema: serve the flight controller's own schema and its values over MSP.
 *
 * This file is part of Rotorflight and is licensed GPL-3.0-or-later.
 *
 * Two halves with different risks.
 *
 * The schema half — HELLO and CHUNK — is read-only by construction. It
 * advertises a blob linked into flash and serves byte ranges of it. There is no
 * path there that writes anything.
 *
 * The value half — VALUE_READ, VALUE_WRITE, COMMIT, WRITE_STATUS — writes
 * flight controller configuration, so it is written to a different standard:
 *
 *   - Nothing from the request is believed. Every length is checked against
 *     what actually arrived before it is used, because a radio can produce a
 *     truncated frame that still looks well-formed: EdgeTX's pushByte drops
 *     bytes past its buffer and its length guard counts Lua arguments rather
 *     than data, so an overlong push yields a short frame with a length byte
 *     and a CRC that agree with each other and not with the truth.
 *   - A malformed write applies nothing at all. Requests are parsed and sized
 *     in full before a single byte of configuration is touched, so a request
 *     that runs out halfway cannot leave half a batch applied.
 *   - Every write is bounded twice: to the parameter's own storage within its
 *     parameter group, and to the intersection of valueTable's range and the
 *     range the schema published (invariant I6).
 *   - The map from schema parameter id to valueTable entry is verified by name
 *     hash on every use. Writing configuration to the wrong setting because a
 *     generated table drifted is the failure that matters most here, and it is
 *     the one a compile-time guard cannot catch on its own.
 *   - Arming is checked in the firmware, not trusted to the client, and a
 *     commit while armed is refused outright.
 *
 * The only state this file keeps is the sequence cache that makes a retried
 * write idempotent, and a count of what has changed since the last commit.
 * Nothing here runs outside an MSP request.
 */

#include "platform.h"

#include <string.h>

#include "cli/settings.h"
#include "common/streambuf.h"
#include "common/utils.h"
#include "config/config.h"
#include "drivers/system.h"
#include "fc/runtime_config.h"
#include "pg/pg.h"
#include "scheduler/scheduler.h"

#include "msp/msp.h"
#include "msp/crsf_schema.h"

/* spec/30-value-protocol.md §2.1 */
#define CRSF_SCHEMA_READ_OK             0
#define CRSF_SCHEMA_READ_UNKNOWN_PARAM  1
#define CRSF_SCHEMA_READ_DENIED         3

/* spec/30-value-protocol.md §2.2 — the `result` byte */
#define CRSF_SCHEMA_WRITE_OK        0
#define CRSF_SCHEMA_WRITE_PARTIAL   1
#define CRSF_SCHEMA_WRITE_REJECTED  2

#define CRSF_SCHEMA_RESULT_VALIDATED_ONLY  0x40
#define CRSF_SCHEMA_RESULT_REPLAY          0x80

/* spec/30-value-protocol.md §2.2 — per-entry status */
#define CRSF_SCHEMA_APPLIED        0
#define CRSF_SCHEMA_CLAMPED        1
#define CRSF_SCHEMA_UNCHANGED      2
#define CRSF_SCHEMA_UNKNOWN_PARAM  3
#define CRSF_SCHEMA_READONLY       4
#define CRSF_SCHEMA_REFUSED_ARMED  5
#define CRSF_SCHEMA_TYPE_MISMATCH  6
#define CRSF_SCHEMA_OUT_OF_RANGE   7
#define CRSF_SCHEMA_DENIED         8

/* spec/30-value-protocol.md §2.3 */
#define CRSF_SCHEMA_COMMITTED          0
#define CRSF_SCHEMA_NOTHING_TO_COMMIT  1
#define CRSF_SCHEMA_COMMIT_REFUSED     2

#define CRSF_SCHEMA_WRITE_FLAG_VALIDATE_ONLY  0x01
#define CRSF_SCHEMA_COMMIT_FLAG_REBOOT_AFTER  0x01

/*
 * Serves identity and capability.
 *
 * The board UID and the schema id are separate on purpose (invariant I3): the
 * blob is a function of the firmware build and is shared by every aircraft
 * running it, while the UID is what tells a human which aircraft they are
 * talking to.
 *
 * Layout is spec/20-transport.md §3. A client is required to tolerate a longer
 * response than it expects, so appending fields in a later revision is safe.
 */
static void crsfSchemaHello(sbuf_t *dst)
{
    sbufWriteU8(dst, CRSF_SCHEMA_PROTOCOL_MAJOR);
    sbufWriteU8(dst, CRSF_SCHEMA_PROTOCOL_MINOR);

    /* schema_id: the first 8 bytes of the blob's own digest, at offset 16. */
    sbufWriteData(dst, &crsfSchemaBlob[16], 8);

    sbufWriteU32(dst, crsfSchemaBlobSize);
    sbufWriteU16(dst, CRSF_SCHEMA_MAX_CHUNK);

    /* encodings: identity only in format 1.0. */
    sbufWriteU8(dst, 0x01);

    sbufWriteU8(dst, CRSF_SCHEMA_CAPS);

    sbufWriteU16(dst, crsfSchemaDynamicRevision());

    /* The STM32 96-bit unique id, little-endian per word. */
    sbufWriteU8(dst, 12);
    sbufWriteU32(dst, U_ID_0);
    sbufWriteU32(dst, U_ID_1);
    sbufWriteU32(dst, U_ID_2);
}

/*
 * The dynamic descriptor — spec/40-dynamic-descriptor.md.
 *
 * Everything the blob cannot say because it is a function of the firmware build
 * rather than of what the aircraft is doing right now. Two records here and no
 * more: arming state, and which profile bank each scoped parameter refers to.
 *
 * The revision is what makes this affordable. A client polls HELLO, which is
 * one cheap frame, and re-reads this only when the number moves — so the cost
 * of live state is a comparison rather than a transfer.
 */

/*
 * Bumped when anything in the descriptor changes, and NOT on arming.
 *
 * spec/40 §1 says a device SHOULD NOT churn the revision for arming state
 * alone, and §2.3 says why: arming changes far more often than anything else
 * here, and a revision that moves on every arm makes every client re-read the
 * whole descriptor on every flight. Arming reaches a client through the normal
 * telemetry stream; this record is the connect-time snapshot.
 *
 * The consequence is stated plainly because it is a real one: a client that
 * polls only the revision will hold a stale ARMING_STATE. That is safe here and
 * would not be in a client that used it for enforcement — which is exactly why
 * §2.3 calls it a courtesy and the refusal lives in crsfSchemaValueWrite
 * (invariant I6).
 */
static uint16_t crsfSchemaRevision;

uint16_t crsfSchemaDynamicRevision(void)
{
    return crsfSchemaRevision;
}

void crsfSchemaDynamicChanged(void)
{
    crsfSchemaRevision++;
}

/* One TLV record: u8 tag, u16 length, payload. */
static void crsfSchemaDynamicRecord(sbuf_t *dst, uint8_t tag, const uint8_t *payload,
                                    uint16_t length)
{
    sbufWriteU8(dst, tag);
    sbufWriteU16(dst, length);
    sbufWriteData(dst, payload, length);
}

static mspResult_e crsfSchemaDynamic(sbuf_t *dst)
{
    sbufWriteU16(dst, crsfSchemaRevision);

    /* Records MUST be sorted ascending by tag (spec/40 §1). */

    /* 0x03 ARMING_STATE: u8 state, u32 disable_flags. */
    uint8_t arming[5];
    uint8_t state = 0;
    if (ARMING_FLAG(ARMED)) {
        state |= CRSF_SCHEMA_ARMED;
    }
    /*
     * The disable flags are opaque to the specification and MUST NOT be
     * interpreted by a client (§2.3) — they are Rotorflight's own bitfield,
     * passed through so a human can be shown a number that means something to
     * somebody reading the firmware.
     */
    const uint32_t disableFlags = (uint32_t)getArmingDisableFlags();
    if (disableFlags != 0) {
        state |= CRSF_SCHEMA_ARMING_DISABLED;
    }
    arming[0] = state;
    arming[1] = (uint8_t)(disableFlags & 0xFF);
    arming[2] = (uint8_t)((disableFlags >> 8) & 0xFF);
    arming[3] = (uint8_t)((disableFlags >> 16) & 0xFF);
    arming[4] = (uint8_t)((disableFlags >> 24) & 0xFF);
    crsfSchemaDynamicRecord(dst, CRSF_SCHEMA_DYN_ARMING_STATE, arming, sizeof(arming));

    /*
     * 0x04 ACTIVE_PROFILE, once per bank kind: u8 kind, u8 index.
     *
     * Repeatable records are ordered by their first payload field, which is
     * `kind`, so PID before rate.
     *
     * This is the record that stops a tuning session being thrown away. A
     * PROFILE_SCOPED parameter means something different depending on which
     * bank is live, and a client that does not show which one it is editing
     * will eventually have somebody tune profile 2 believing it is profile 1.
     */
    const uint8_t pid[2] = { CRSF_SCHEMA_PROFILE_KIND_PID, getCurrentPidProfileIndex() };
    crsfSchemaDynamicRecord(dst, CRSF_SCHEMA_DYN_ACTIVE_PROFILE, pid, sizeof(pid));

    const uint8_t rate[2] = {
        CRSF_SCHEMA_PROFILE_KIND_RATE, getCurrentControlRateProfileIndex(),
    };
    crsfSchemaDynamicRecord(dst, CRSF_SCHEMA_DYN_ACTIVE_PROFILE, rate, sizeof(rate));

    return MSP_RESULT_ACK;
}

/*
 * Serves a byte range of the blob.
 *
 * The length is clamped three ways — to what was asked for, to what this
 * firmware will serve, and to what remains — and the offset and the clamped
 * length are echoed. spec/20-transport.md §4 requires the client to use the
 * echoed values rather than its own request, which is what makes a duplicated
 * or reordered response harmless.
 *
 * An offset at or past the end returns length 0. That is the normal
 * end-of-transfer signal, not an error.
 */
static mspResult_e crsfSchemaChunk(sbuf_t *src, sbuf_t *dst)
{
    /* offset(4) + length(2) + encoding(1) */
    if (sbufBytesRemaining(src) < 7) {
        return MSP_RESULT_ERROR;
    }

    const uint32_t offset = sbufReadU32(src);
    const uint16_t requested = sbufReadU16(src);
    const uint8_t encoding = sbufReadU8(src);

    uint32_t start = offset;
    if (start > crsfSchemaBlobSize) {
        start = crsfSchemaBlobSize;
    }

    uint32_t length = requested;
    if (length > CRSF_SCHEMA_MAX_CHUNK) {
        length = CRSF_SCHEMA_MAX_CHUNK;
    }
    if (length > crsfSchemaBlobSize - start) {
        length = crsfSchemaBlobSize - start;
    }

    sbufWriteU32(dst, start);

    /*
     * Always identity. A client that asked for something else is required to
     * check the echoed encoding rather than assume it was honoured.
     */
    UNUSED(encoding);
    sbufWriteU8(dst, 0);

    sbufWriteU16(dst, length);
    if (length > 0) {
        sbufWriteData(dst, &crsfSchemaBlob[start], length);
    }

    return MSP_RESULT_ACK;
}

/* ------------------------------------------------------------------------ */
/* Finding a setting                                                        */
/* ------------------------------------------------------------------------ */

/*
 * FNV-1a, folded to 16 bits.
 *
 * Must match crsfSchemaNameHash in tools/gen-blob-c.ts exactly; the two are a
 * pair, and the test harness checks that they agree on every mapped parameter.
 * Nothing cryptographic is wanted here — this detects a table that has moved
 * under the map, not an adversary.
 */
static uint16_t crsfSchemaNameHash(const char *name)
{
    uint32_t hash = 2166136261u;
    for (const char *c = name; *c != '\0'; c++) {
        hash ^= (uint8_t)*c;
        hash *= 16777619u;
    }
    return (uint16_t)((hash >> 16) ^ hash);
}

/* The map is generated sorted by paramId, so this can be a binary search. */
static const crsfSchemaParam_t *crsfSchemaFind(uint16_t paramId)
{
    uint16_t low = 0;
    uint16_t high = crsfSchemaParamMapCount;

    while (low < high) {
        const uint16_t mid = low + (high - low) / 2;
        if (crsfSchemaParamMap[mid].paramId < paramId) {
            low = mid + 1;
        } else if (crsfSchemaParamMap[mid].paramId > paramId) {
            high = mid;
        } else {
            return &crsfSchemaParamMap[mid];
        }
    }
    return NULL;
}

/*
 * The valueTable entry this map entry names, or NULL if it no longer does.
 *
 * The index came out of a generator that read the preprocessed settings.c for
 * this build, and the generated file refuses to compile into another version or
 * target. That leaves one gap: two builds of the same version and target with
 * different feature flags have different tables at the same indices. The name
 * hash closes it. Reporting the parameter as unknown is the right answer to
 * that — it is exactly what a client sees when its schema is newer than the
 * firmware, and it is handled.
 */
static const clivalue_t *crsfSchemaSetting(const crsfSchemaParam_t *entry)
{
    if (entry->valueIndex >= valueTableEntryCount) {
        return NULL;
    }
    const clivalue_t *value = &valueTable[entry->valueIndex];
    if (crsfSchemaNameHash(value->name) != entry->nameHash) {
        return NULL;
    }
    return value;
}

/* ------------------------------------------------------------------------ */
/* Reaching a setting's storage                                             */
/* ------------------------------------------------------------------------ */

/* Bytes of one stored element. Zero for a type this firmware cannot address. */
static uint8_t crsfSchemaElementSize(const clivalue_t *value)
{
    switch (value->type & VALUE_TYPE_MASK) {
    case VAR_UINT8:
    case VAR_INT8:
        return 1;
    case VAR_UINT16:
    case VAR_INT16:
        return 2;
    case VAR_UINT32:
        return 4;
    default:
        return 0;
    }
}

static uint8_t crsfSchemaElementCount(const clivalue_t *value)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_ARRAY) {
        return value->config.array.length;
    }
    return 1;
}

/*
 * Bytes on the wire per element.
 *
 * A MODE_BITSET setting is one bit of a stored byte, half-word or word, and the
 * schema renders it as a bool — so it is one byte on the wire whatever it
 * occupies in RAM. Confusing the two is how a bool write ends up two bytes
 * short of the length the client sent.
 */
static uint8_t crsfSchemaWireElementSize(const clivalue_t *value)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_BITSET) {
        return 1;
    }
    return crsfSchemaElementSize(value);
}

/* Bytes of RAM the setting owns. Strings own their whole buffer. */
static uint16_t crsfSchemaStorageBytes(const clivalue_t *value)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_STRING) {
        return value->config.string.maxlength;
    }
    return (uint16_t)crsfSchemaElementSize(value) * crsfSchemaElementCount(value);
}

/*
 * Address of a setting's storage, or NULL if it cannot be reached safely.
 *
 * This is cli.c's getValueOffset and cliGetValuePointer with two differences,
 * both deliberate.
 *
 * The profile stride comes from pgElementSize() rather than from
 * sizeof(pidProfile_t). It is the same number — the registry records the size
 * of one element of the group — but taking it from the registry means this file
 * does not have to include, and stay in step with, the definition of every
 * profile struct in the firmware.
 *
 * And it bounds-checks. cli.c does not need to: it only ever reaches settings
 * through valueTable, from a console a human is typing at. This reaches them
 * from a radio link, so the span is checked against the parameter group's own
 * size before anything is returned. A setting that does not fit inside its
 * group is a generated-table bug, and the answer to it is to refuse rather than
 * to write past the end of a config struct.
 */
static uint8_t *crsfSchemaValuePointer(const clivalue_t *value)
{
    const pgRegistry_t *reg = pgFind(value->pgn);
    if (reg == NULL || reg->length == 0 || reg->address == NULL) {
        return NULL;
    }

    uint32_t offset = value->offset;
    switch (value->type & VALUE_SECTION_MASK) {
    case PROFILE_VALUE:
        offset += (uint32_t)pgElementSize(reg) * getCurrentPidProfileIndex();
        break;
    case PROFILE_RATE_VALUE:
        offset += (uint32_t)pgElementSize(reg) * getCurrentControlRateProfileIndex();
        break;
    default:
        break;
    }

    const uint16_t bytes = crsfSchemaStorageBytes(value);
    if (bytes == 0 || offset + bytes > pgSize(reg)) {
        return NULL;
    }
    return reg->address + offset;
}

/*
 * One element, widened to signed 64-bit.
 *
 * Every storage type settings.c can express fits in an int64_t with its sign
 * intact, including a uint32 at 4294967295. Carrying values around in one type
 * is what keeps the clamp below from needing a signed and an unsigned variant
 * of every comparison.
 */
static int64_t crsfSchemaGetRaw(const clivalue_t *value, const uint8_t *base, uint8_t index)
{
    switch (value->type & VALUE_TYPE_MASK) {
    case VAR_UINT8:
        return ((const uint8_t *)base)[index];
    case VAR_INT8:
        return ((const int8_t *)base)[index];
    case VAR_UINT16:
        return ((const uint16_t *)base)[index];
    case VAR_INT16:
        return ((const int16_t *)base)[index];
    case VAR_UINT32:
        return ((const uint32_t *)base)[index];
    default:
        return 0;
    }
}

static void crsfSchemaSetRaw(const clivalue_t *value, uint8_t *base, uint8_t index, int64_t v)
{
    switch (value->type & VALUE_TYPE_MASK) {
    case VAR_UINT8:
        ((uint8_t *)base)[index] = (uint8_t)v;
        break;
    case VAR_INT8:
        ((int8_t *)base)[index] = (int8_t)v;
        break;
    case VAR_UINT16:
        ((uint16_t *)base)[index] = (uint16_t)v;
        break;
    case VAR_INT16:
        ((int16_t *)base)[index] = (int16_t)v;
        break;
    case VAR_UINT32:
        ((uint32_t *)base)[index] = (uint32_t)v;
        break;
    default:
        break;
    }
}

/* As above, but a MODE_BITSET setting reads and writes only its own bit. */
static int64_t crsfSchemaGet(const clivalue_t *value, const uint8_t *base, uint8_t index)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_BITSET) {
        const uint32_t mask = 1u << value->config.bitpos;
        return ((uint32_t)crsfSchemaGetRaw(value, base, 0) & mask) ? 1 : 0;
    }
    return crsfSchemaGetRaw(value, base, index);
}

static void crsfSchemaSet(const clivalue_t *value, uint8_t *base, uint8_t index, int64_t v)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_BITSET) {
        const uint32_t mask = 1u << value->config.bitpos;
        uint32_t stored = (uint32_t)crsfSchemaGetRaw(value, base, 0);
        stored = v ? (stored | mask) : (stored & ~mask);
        crsfSchemaSetRaw(value, base, 0, stored);
        return;
    }
    crsfSchemaSetRaw(value, base, index, v);
}

/* ------------------------------------------------------------------------ */
/* Ranges                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * The range the firmware's own table states, mirroring cli.c's getMinMax.
 *
 * MODE_ARRAY is the interesting one: settings.c gives array settings a length
 * and no range at all, so the storage type's full span is all the table knows.
 * That is why the schema's own range matters — see crsfSchemaBounds.
 */
static void crsfSchemaTableBounds(const clivalue_t *value, int64_t *lo, int64_t *hi)
{
    switch (value->type & VALUE_MODE_MASK) {
    case MODE_DIRECT:
        if ((value->type & VALUE_TYPE_MASK) == VAR_UINT32) {
            *lo = 0;
            *hi = value->config.u32Max;
        } else if ((value->type & VALUE_TYPE_MASK) == VAR_UINT8
                || (value->type & VALUE_TYPE_MASK) == VAR_UINT16) {
            *lo = value->config.minmaxUnsigned.min;
            *hi = value->config.minmaxUnsigned.max;
        } else {
            *lo = value->config.minmax.min;
            *hi = value->config.minmax.max;
        }
        return;

    case MODE_LOOKUP: {
        const lookupTableEntry_t *table = &lookupTables[value->config.lookup.tableIndex];
        *lo = 0;
        *hi = table->valueCount > 0 ? table->valueCount - 1 : 0;
        return;
    }

    case MODE_BITSET:
        *lo = 0;
        *hi = 1;
        return;

    default:
        break;
    }

    switch (value->type & VALUE_TYPE_MASK) {
    case VAR_UINT8:  *lo = 0;           *hi = UINT8_MAX;  return;
    case VAR_INT8:   *lo = INT8_MIN;    *hi = INT8_MAX;   return;
    case VAR_UINT16: *lo = 0;           *hi = UINT16_MAX; return;
    case VAR_INT16:  *lo = INT16_MIN;   *hi = INT16_MAX;  return;
    case VAR_UINT32: *lo = 0;           *hi = UINT32_MAX; return;
    default:         *lo = 0;           *hi = 0;          return;
    }
}

/*
 * The range this firmware will actually accept: the tighter end of each.
 *
 * The schema may have narrowed the table — gov_headspeed is 0..4000 published
 * against 0..50000 stored — and a device is required to enforce what it
 * published (invariant I6). It may not widen it: the table is the storage, and
 * the map is generated, so where they disagree the table wins on safety
 * grounds.
 */
static void crsfSchemaBounds(const crsfSchemaParam_t *entry, const clivalue_t *value,
                             int64_t *lo, int64_t *hi)
{
    crsfSchemaTableBounds(value, lo, hi);

    /*
     * A VAR_UINT32 range does not fit a signed 32-bit field, so the generator
     * stores it reinterpreted and it is read back the same way. Every other
     * storage type this table has fits signed.
     */
    int64_t schemaLo;
    int64_t schemaHi;
    if ((value->type & VALUE_TYPE_MASK) == VAR_UINT32) {
        schemaLo = (uint32_t)entry->min;
        schemaHi = (uint32_t)entry->max;
    } else {
        schemaLo = entry->min;
        schemaHi = entry->max;
    }

    if (schemaLo > *lo) {
        *lo = schemaLo;
    }
    if (schemaHi < *hi) {
        *hi = schemaHi;
    }
    if (*hi < *lo) {
        /* A map that contradicts the table leaves exactly one safe value. */
        *hi = *lo;
    }
}

/* ------------------------------------------------------------------------ */
/* Values on the wire                                                       */
/* ------------------------------------------------------------------------ */

/*
 * Length of a value on the wire — spec/30-value-protocol.md §3.
 *
 * A string is variable: it carries the characters it has and no terminator, so
 * this needs its storage to measure it.
 */
static uint8_t crsfSchemaWireLength(const clivalue_t *value, const uint8_t *base)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_STRING) {
        const uint8_t max = value->config.string.maxlength;
        uint8_t length = 0;
        while (length < max && base[length] != '\0') {
            length++;
        }
        return length;
    }
    return crsfSchemaWireElementSize(value) * crsfSchemaElementCount(value);
}

static void crsfSchemaWriteValue(sbuf_t *dst, const clivalue_t *value, const uint8_t *base)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_STRING) {
        sbufWriteData(dst, base, crsfSchemaWireLength(value, base));
        return;
    }

    const uint8_t size = crsfSchemaWireElementSize(value);
    const uint8_t count = crsfSchemaElementCount(value);

    for (uint8_t i = 0; i < count; i++) {
        const uint32_t raw = (uint32_t)crsfSchemaGet(value, base, i);
        for (uint8_t b = 0; b < size; b++) {
            sbufWriteU8(dst, (uint8_t)(raw >> (8 * b)));
        }
    }
}

/* One element off the wire, sign-extended per the setting's storage type. */
static int64_t crsfSchemaReadElement(const clivalue_t *value, const uint8_t *bytes)
{
    if ((value->type & VALUE_MODE_MASK) == MODE_BITSET) {
        return bytes[0] != 0 ? 1 : 0;
    }

    const uint8_t size = crsfSchemaWireElementSize(value);
    uint32_t raw = 0;
    for (uint8_t b = 0; b < size; b++) {
        raw |= (uint32_t)bytes[b] << (8 * b);
    }

    switch (value->type & VALUE_TYPE_MASK) {
    case VAR_INT8:
        return (int8_t)raw;
    case VAR_INT16:
        return (int16_t)raw;
    default:
        return raw;
    }
}

/* ------------------------------------------------------------------------ */
/* Sequence cache — spec/30-value-protocol.md §5                            */
/* ------------------------------------------------------------------------ */

/*
 * The last four write or commit acknowledgements, so that a client retrying a
 * timed-out operation gets the original answer instead of applying it twice.
 *
 * This is nearly all the RAM this file holds, and it is held because the link
 * is lossy in both directions: a client that hears nothing cannot tell a lost
 * request from a lost reply, and retrying blindly would race a Configurator on
 * USB with a radio on the air.
 *
 * .bss, so a reboot clears it — which the specification requires, and which is
 * why an empty slot is spelt as kind == CRSF_SCHEMA_STATUS_UNKNOWN_SEQ rather
 * than needing an init call.
 */
typedef struct crsfSchemaSeqEntry_s {
    uint16_t seq;
    uint8_t  kind;
    uint8_t  length;
    uint8_t  payload[CRSF_SCHEMA_MAX_ACK_LEN];
} crsfSchemaSeqEntry_t;

static crsfSchemaSeqEntry_t crsfSchemaSeqCache[CRSF_SCHEMA_SEQ_SLOTS];
static uint8_t crsfSchemaSeqNext;

/*
 * Parameters this protocol has changed since the last commit.
 *
 * Reported as `changed_count`. It counts what came through here and nothing
 * else: a Configurator writing over USB does not pass this way and is not
 * visible to it, so this is a lower bound on what a commit persists, not a
 * measurement of it.
 */
static uint16_t crsfSchemaChangedCount;

static const crsfSchemaSeqEntry_t *crsfSchemaSeqFind(uint16_t seq, uint8_t kind)
{
    /* Sequence 0 means "no idempotency requested" and is never cached. */
    if (seq == 0) {
        return NULL;
    }
    for (uint8_t i = 0; i < CRSF_SCHEMA_SEQ_SLOTS; i++) {
        if (crsfSchemaSeqCache[i].kind == kind && crsfSchemaSeqCache[i].seq == seq) {
            return &crsfSchemaSeqCache[i];
        }
    }
    return NULL;
}

static void crsfSchemaSeqRemember(uint16_t seq, uint8_t kind,
                                  const uint8_t *payload, uint8_t length)
{
    if (seq == 0 || length > CRSF_SCHEMA_MAX_ACK_LEN) {
        return;
    }
    crsfSchemaSeqEntry_t *slot = &crsfSchemaSeqCache[crsfSchemaSeqNext];
    slot->seq = seq;
    slot->kind = kind;
    slot->length = length;
    memcpy(slot->payload, payload, length);
    crsfSchemaSeqNext = (crsfSchemaSeqNext + 1) % CRSF_SCHEMA_SEQ_SLOTS;
}

/*
 * Re-emits a cached acknowledgement with the REPLAY bit set, and applies
 * nothing. `result` is at offset 2 of both a write and a commit response, which
 * is what lets this be one function.
 */
static bool crsfSchemaReplay(uint16_t seq, uint8_t kind, sbuf_t *dst)
{
    const crsfSchemaSeqEntry_t *slot = crsfSchemaSeqFind(seq, kind);
    if (slot == NULL || slot->length < 3) {
        return false;
    }
    if (sbufBytesRemaining(dst) < slot->length) {
        return false;
    }

    uint8_t *start = sbufPtr(dst);
    sbufWriteData(dst, slot->payload, slot->length);
    start[2] |= CRSF_SCHEMA_RESULT_REPLAY;
    return true;
}

/* ------------------------------------------------------------------------ */
/* VALUE_READ                                                               */
/* ------------------------------------------------------------------------ */

/*
 * Reads values — spec/30-value-protocol.md §2.1.
 *
 * Entries come back in the order requested, and the device may return fewer
 * than were asked for; the client re-requests the remainder. That clause is
 * what lets this stop as soon as the next entry would push the response past a
 * telemetry frame, rather than having to refuse a batch it could mostly serve.
 *
 * At least one entry is always emitted, even if it alone exceeds the budget. A
 * response of zero entries to a non-empty request would leave a client asking
 * the same question forever.
 */
static mspResult_e crsfSchemaValueRead(sbuf_t *src, sbuf_t *dst)
{
    if (sbufBytesRemaining(src) < 1) {
        return MSP_RESULT_ERROR;
    }
    const uint8_t requested = sbufReadU8(src);

    /*
     * The count is checked against what actually arrived. A frame truncated in
     * flight can still carry a plausible count, and reading past the end of the
     * request buffer to honour it is exactly the bug that would follow.
     */
    if (sbufBytesRemaining(src) < requested * 2) {
        return MSP_RESULT_ERROR;
    }

    uint8_t *countPtr = sbufPtr(dst);
    sbufWriteU8(dst, 0);

    uint8_t served = 0;
    uint16_t used = 1;

    for (uint8_t i = 0; i < requested && served < CRSF_SCHEMA_MAX_READ_BATCH; i++) {
        const uint16_t paramId = sbufReadU16(src);

        const crsfSchemaParam_t *entry = crsfSchemaFind(paramId);
        const clivalue_t *value = entry != NULL ? crsfSchemaSetting(entry) : NULL;
        const uint8_t *base = value != NULL ? crsfSchemaValuePointer(value) : NULL;

        uint8_t status = CRSF_SCHEMA_READ_OK;
        uint8_t length = 0;

        if (entry == NULL || value == NULL) {
            status = CRSF_SCHEMA_READ_UNKNOWN_PARAM;
        } else if (base == NULL) {
            /* Known, but this build cannot reach its storage. Say so rather
             * than inventing a value for it. */
            status = CRSF_SCHEMA_READ_DENIED;
        } else {
            length = crsfSchemaWireLength(value, base);
        }

        const uint16_t entryBytes = 4 + length;
        if (served > 0 && (used + entryBytes > CRSF_SCHEMA_MAX_ACK_LEN
                           || (int)entryBytes > sbufBytesRemaining(dst))) {
            break;
        }

        sbufWriteU16(dst, paramId);
        sbufWriteU8(dst, status);
        sbufWriteU8(dst, length);
        if (length > 0) {
            crsfSchemaWriteValue(dst, value, base);
        }

        used += entryBytes;
        served++;
    }

    *countPtr = served;
    return MSP_RESULT_ACK;
}

/* ------------------------------------------------------------------------ */
/* VALUE_WRITE                                                              */
/* ------------------------------------------------------------------------ */

typedef struct crsfSchemaWriteItem_s {
    uint16_t paramId;
    uint8_t length;
    const uint8_t *bytes;
} crsfSchemaWriteItem_t;

/*
 * Decides what happens to one entry, and optionally makes it happen.
 *
 * Called twice per entry: once with `dst` NULL to size the acknowledgement, and
 * once for real. The status a dry run computes is the status the real pass
 * computes, and — this is the part that matters — the *length* is the same
 * either way, because every status that carries a value carries the
 * parameter's own value, whose length does not depend on the decision. So the
 * sizing pass is exact even if the aircraft arms between the two.
 *
 * `commit` is false for a VALIDATE_ONLY request, which asks what the device
 * would do without doing it.
 */
static uint8_t crsfSchemaApplyOne(const crsfSchemaWriteItem_t *item, bool commit,
                                  sbuf_t *dst, uint8_t *lengthOut)
{
    *lengthOut = 0;

    const crsfSchemaParam_t *entry = crsfSchemaFind(item->paramId);
    const clivalue_t *value = entry != NULL ? crsfSchemaSetting(entry) : NULL;
    if (value == NULL) {
        return CRSF_SCHEMA_UNKNOWN_PARAM;
    }

    uint8_t *base = crsfSchemaValuePointer(value);
    if (base == NULL) {
        return CRSF_SCHEMA_UNKNOWN_PARAM;
    }

    /*
     * From here on the parameter exists and can be read, so every outcome
     * carries the value the device holds — spec/30-value-protocol.md §2.2
     * requires it, so that a refused write still corrects the client's display
     * in one round trip (invariant I7).
     */
    const uint8_t current = crsfSchemaWireLength(value, base);
    *lengthOut = current;

    if ((entry->flags & CRSF_SCHEMA_PARAM_READONLY) != 0) {
        if (dst != NULL) {
            crsfSchemaWriteValue(dst, value, base);
        }
        return CRSF_SCHEMA_READONLY;
    }

    /* Length and encoding, before anything else looks at the bytes. */
    const bool isString = (value->type & VALUE_MODE_MASK) == MODE_STRING;
    if (isString) {
        /*
         * Only the maximum is checked. cli.c also has a minimum, but treats a
         * shorter string as a request to clear the field rather than as an
         * error, which is what a zero-length write does here — and every string
         * setting in Rotorflight has a minimum of 1, so the two agree on every
         * input this firmware can be given.
         */
        if (item->length > value->config.string.maxlength) {
            *lengthOut = 0;
            return CRSF_SCHEMA_TYPE_MISMATCH;
        }
    } else {
        const uint8_t expected =
            crsfSchemaWireElementSize(value) * crsfSchemaElementCount(value);
        if (expected == 0 || item->length != expected) {
            /* A partial array is not a short write, it is a different value.
             * spec/30-value-protocol.md §3 requires it to be refused. */
            *lengthOut = 0;
            return CRSF_SCHEMA_TYPE_MISMATCH;
        }
    }

    /*
     * The safety class is enforced here, in the device, because a client's
     * schema may be a version behind and because a client may simply be wrong
     * (invariant I6). Only FIELD may be written while armed.
     */
    if (ARMING_FLAG(ARMED) && entry->safetyClass != CRSF_SCHEMA_SAFETY_FIELD) {
        if (dst != NULL) {
            crsfSchemaWriteValue(dst, value, base);
        }
        return CRSF_SCHEMA_REFUSED_ARMED;
    }

    if (isString) {
        /*
         * A write-once string — the board name is one — may be set from empty
         * and then not changed. cli.c has the same rule; a radio must not be
         * able to route around it.
         */
        const uint8_t max = value->config.string.maxlength;
        if ((value->config.string.flags & STRING_FLAGS_WRITEONCE) != 0
            && current != 0
            && !(current == item->length && memcmp(base, item->bytes, item->length) == 0)) {
            if (dst != NULL) {
                crsfSchemaWriteValue(dst, value, base);
            }
            return CRSF_SCHEMA_DENIED;
        }

        if (current == item->length && memcmp(base, item->bytes, item->length) == 0) {
            if (dst != NULL) {
                crsfSchemaWriteValue(dst, value, base);
            }
            return CRSF_SCHEMA_UNCHANGED;
        }

        if (commit) {
            memset(base, 0, max);
            memcpy(base, item->bytes, item->length);
            crsfSchemaChangedCount++;
            setConfigDirty();
        }
        *lengthOut = item->length;
        if (dst != NULL) {
            sbufWriteData(dst, item->bytes, item->length);
        }
        return CRSF_SCHEMA_APPLIED;
    }

    int64_t lo;
    int64_t hi;
    crsfSchemaBounds(entry, value, &lo, &hi);

    const uint8_t size = crsfSchemaWireElementSize(value);
    const uint8_t count = crsfSchemaElementCount(value);
    const bool isLookup = (value->type & VALUE_MODE_MASK) == MODE_LOOKUP;

    bool clamped = false;
    bool changed = false;

    for (uint8_t i = 0; i < count; i++) {
        int64_t requested = crsfSchemaReadElement(value, item->bytes + i * size);
        if (requested < lo || requested > hi) {
            /*
             * An enumeration is the one place clamping would be a lie: the
             * numbers are names, and the value next to the one asked for is a
             * different governor mode, not a slightly smaller one. Everything
             * else clamps, because a knob that stops at the limit is what a
             * pilot expects.
             */
            if (isLookup) {
                if (dst != NULL) {
                    crsfSchemaWriteValue(dst, value, base);
                }
                return CRSF_SCHEMA_OUT_OF_RANGE;
            }
            requested = requested < lo ? lo : hi;
            clamped = true;
        }
        if (crsfSchemaGet(value, base, i) != requested) {
            changed = true;
        }
    }

    if (!changed) {
        /*
         * UNCHANGED wins over CLAMPED when the clamp landed on the value that
         * was already there. Both are true and both carry the same value back,
         * but "no write performed" is the more specific of the two, and it is
         * what the reference device says — the two implementations agreeing
         * byte for byte is worth more here than a shade of meaning.
         */
        if (dst != NULL) {
            crsfSchemaWriteValue(dst, value, base);
        }
        return CRSF_SCHEMA_UNCHANGED;
    }

    if (commit) {
        for (uint8_t i = 0; i < count; i++) {
            int64_t requested = crsfSchemaReadElement(value, item->bytes + i * size);
            if (requested < lo) {
                requested = lo;
            } else if (requested > hi) {
                requested = hi;
            }
            crsfSchemaSet(value, base, i, requested);
        }
        crsfSchemaChangedCount++;
        setConfigDirty();
    }

    if (dst != NULL) {
        if (commit) {
            crsfSchemaWriteValue(dst, value, base);
        } else {
            /*
             * VALIDATE_ONLY: nothing was stored, so the answer has to be the
             * value that *would* result. Writing the stored one here would tell
             * the client its edit had been rejected.
             */
            for (uint8_t i = 0; i < count; i++) {
                int64_t requested = crsfSchemaReadElement(value, item->bytes + i * size);
                if (requested < lo) {
                    requested = lo;
                } else if (requested > hi) {
                    requested = hi;
                }
                const uint32_t raw = (uint32_t)requested;
                for (uint8_t b = 0; b < size; b++) {
                    sbufWriteU8(dst, (uint8_t)(raw >> (8 * b)));
                }
            }
        }
    }

    return clamped ? CRSF_SCHEMA_CLAMPED : CRSF_SCHEMA_APPLIED;
}

/*
 * Writes values — spec/30-value-protocol.md §2.2.
 *
 * Three passes, and the order is the point. Parse the whole request first, so a
 * truncated one is refused before it can apply a prefix of itself. Size the
 * acknowledgement second, so a batch whose reply would not fit is rejected
 * whole rather than half-answered. Only then write anything.
 */
static mspResult_e crsfSchemaValueWrite(sbuf_t *src, sbuf_t *dst)
{
    /* seq(2) + flags(1) + count(1) */
    if (sbufBytesRemaining(src) < 4) {
        return MSP_RESULT_ERROR;
    }

    const uint16_t seq = sbufReadU16(src);
    const uint8_t flags = sbufReadU8(src);
    const uint8_t count = sbufReadU8(src);

    if (crsfSchemaReplay(seq, CRSF_SCHEMA_STATUS_WRITE, dst)) {
        return MSP_RESULT_ACK;
    }

    uint8_t *start = sbufPtr(dst);
    const bool validateOnly = (flags & CRSF_SCHEMA_WRITE_FLAG_VALIDATE_ONLY) != 0;

    /*
     * A reserved flag bit set is a request this firmware cannot honour as
     * asked. It refuses rather than guessing, because the guess would be a
     * configuration write. `REJECTED` with no entries says exactly that, and
     * says it in the protocol rather than as a transport error.
     */
    const bool badFlags = (flags & ~CRSF_SCHEMA_WRITE_FLAG_VALIDATE_ONLY) != 0;

    /*
     * Refusals that leave the configuration untouched, decided before the
     * entries are even parsed. Both are answered the same way — the client sees
     * a whole batch declined and can split it or fix it, which is better than
     * an acknowledgement it has to unpick.
     */
    if (badFlags || count > CRSF_SCHEMA_MAX_WRITE_BATCH) {
        sbufWriteU16(dst, seq);
        sbufWriteU8(dst, CRSF_SCHEMA_WRITE_REJECTED);
        sbufWriteU8(dst, 0);
        crsfSchemaSeqRemember(seq, CRSF_SCHEMA_STATUS_WRITE,
                              start, (uint8_t)(sbufPtr(dst) - start));
        return MSP_RESULT_ACK;
    }

    crsfSchemaWriteItem_t items[CRSF_SCHEMA_MAX_WRITE_BATCH];

    for (uint8_t i = 0; i < count; i++) {
        /* param_id(2) + length(1) */
        if (sbufBytesRemaining(src) < 3) {
            return MSP_RESULT_ERROR;
        }
        items[i].paramId = sbufReadU16(src);
        items[i].length = sbufReadU8(src);
        if (sbufBytesRemaining(src) < items[i].length) {
            /* Truncated. Nothing has been applied and nothing will be. */
            return MSP_RESULT_ERROR;
        }
        items[i].bytes = sbufPtr(src);
        sbufAdvance(src, items[i].length);
    }

    uint16_t needed = 4;
    for (uint8_t i = 0; i < count; i++) {
        uint8_t length = 0;
        crsfSchemaApplyOne(&items[i], false, NULL, &length);
        needed += 4 + length;
    }

    if (needed > CRSF_SCHEMA_MAX_ACK_LEN || (int)needed > sbufBytesRemaining(dst)) {
        sbufWriteU16(dst, seq);
        sbufWriteU8(dst, CRSF_SCHEMA_WRITE_REJECTED);
        sbufWriteU8(dst, 0);
        crsfSchemaSeqRemember(seq, CRSF_SCHEMA_STATUS_WRITE,
                              start, (uint8_t)(sbufPtr(dst) - start));
        return MSP_RESULT_ACK;
    }

    /*
     * The result byte is not known until every entry has been decided, so its
     * position is remembered and filled in afterwards. Building the response
     * twice to avoid that would mean applying twice.
     */
    sbufWriteU16(dst, seq);
    uint8_t *resultPtr = sbufPtr(dst);
    sbufWriteU8(dst, 0);
    sbufWriteU8(dst, count);

    bool anyApplied = false;
    bool anyRefused = false;

    for (uint8_t i = 0; i < count; i++) {
        sbufWriteU16(dst, items[i].paramId);
        uint8_t *statusPtr = sbufPtr(dst);
        sbufWriteU8(dst, 0);
        uint8_t *lengthPtr = sbufPtr(dst);
        sbufWriteU8(dst, 0);

        uint8_t length = 0;
        const uint8_t status = crsfSchemaApplyOne(&items[i], !validateOnly, dst, &length);
        *statusPtr = status;
        *lengthPtr = length;

        if (status == CRSF_SCHEMA_APPLIED || status == CRSF_SCHEMA_CLAMPED
            || status == CRSF_SCHEMA_UNCHANGED) {
            anyApplied = true;
        } else {
            anyRefused = true;
        }
    }

    uint8_t result;
    if (!anyRefused) {
        result = CRSF_SCHEMA_WRITE_OK;
    } else if (anyApplied) {
        result = CRSF_SCHEMA_WRITE_PARTIAL;
    } else {
        result = CRSF_SCHEMA_WRITE_REJECTED;
    }
    if (validateOnly) {
        result |= CRSF_SCHEMA_RESULT_VALIDATED_ONLY;
    }
    *resultPtr = result;

    crsfSchemaSeqRemember(seq, CRSF_SCHEMA_STATUS_WRITE,
                          start, (uint8_t)(sbufPtr(dst) - start));
    return MSP_RESULT_ACK;
}

/* ------------------------------------------------------------------------ */
/* COMMIT                                                                   */
/* ------------------------------------------------------------------------ */

/*
 * Persists RAM values — spec/30-value-protocol.md §2.3.
 *
 * Refused while armed, without exception. Writing flash stalls the control
 * loop; doing it in flight is not a trade-off, it is a fault. The refusal is
 * here and not in the client because a client can be wrong, old or malicious,
 * and the aircraft cannot be (invariant I6).
 *
 * The write itself goes through saveConfigAndNotify(), which is the firmware's
 * own save path — the same one the CLI, the Configurator and every other
 * consumer use, with the same validation and the same confirmation beep. Using
 * anything else here would mean this protocol persisted configuration in a way
 * nobody else had reviewed.
 *
 * REBOOT_AFTER is accepted and ignored, which spec §2.3 permits. Rebooting
 * needs the MSP layer's own per-port machinery to get the reply out first, and
 * a client is required to re-run the handshake if the link drops anyway.
 */
static mspResult_e crsfSchemaCommit(sbuf_t *src, sbuf_t *dst)
{
    /* seq(2) + flags(1) */
    if (sbufBytesRemaining(src) < 3) {
        return MSP_RESULT_ERROR;
    }

    const uint16_t seq = sbufReadU16(src);
    const uint8_t flags = sbufReadU8(src);

    if ((flags & ~CRSF_SCHEMA_COMMIT_FLAG_REBOOT_AFTER) != 0) {
        /* Unlike a write, a commit has no result code for "I did not
         * understand the request", and this one ends in a flash write. Refuse
         * at the transport level rather than persist on a guess. */
        return MSP_RESULT_ERROR;
    }

    if (crsfSchemaReplay(seq, CRSF_SCHEMA_STATUS_COMMIT, dst)) {
        return MSP_RESULT_ACK;
    }

    uint8_t *start = sbufPtr(dst);
    uint8_t result;
    uint16_t changed = 0;

    if (ARMING_FLAG(ARMED)) {
        result = CRSF_SCHEMA_COMMIT_REFUSED;
    } else if (!isConfigDirty()) {
        result = CRSF_SCHEMA_NOTHING_TO_COMMIT;
    } else {
        changed = crsfSchemaChangedCount;
        crsfSchemaChangedCount = 0;
        /* This takes long enough to upset the scheduler's accounting, and the
         * scheduler is told so — the same thing MSP_EEPROM_WRITE does. */
        schedulerIgnoreTaskStateTime();
        saveConfigAndNotify();
        result = CRSF_SCHEMA_COMMITTED;
    }

    sbufWriteU16(dst, seq);
    sbufWriteU8(dst, result);
    sbufWriteU16(dst, changed);

    crsfSchemaSeqRemember(seq, CRSF_SCHEMA_STATUS_COMMIT,
                          start, (uint8_t)(sbufPtr(dst) - start));
    return MSP_RESULT_ACK;
}

/* ------------------------------------------------------------------------ */
/* WRITE_STATUS                                                             */
/* ------------------------------------------------------------------------ */

/*
 * Says what became of a sequence number — spec/30-value-protocol.md §2.4.
 *
 * The recovery path for a client that lost an acknowledgement and cannot safely
 * retry: after its own restart, say, when it no longer knows whether the write
 * landed. Unlike a retry, this never applies anything, whatever the answer.
 */
static mspResult_e crsfSchemaWriteStatus(sbuf_t *src, sbuf_t *dst)
{
    if (sbufBytesRemaining(src) < 2) {
        return MSP_RESULT_ERROR;
    }
    const uint16_t seq = sbufReadU16(src);

    const crsfSchemaSeqEntry_t *slot = crsfSchemaSeqFind(seq, CRSF_SCHEMA_STATUS_WRITE);
    if (slot == NULL) {
        slot = crsfSchemaSeqFind(seq, CRSF_SCHEMA_STATUS_COMMIT);
    }

    if (slot == NULL || slot->length < 3
        || sbufBytesRemaining(dst) < 1 + slot->length) {
        sbufWriteU8(dst, CRSF_SCHEMA_STATUS_UNKNOWN_SEQ);
        return MSP_RESULT_ACK;
    }

    sbufWriteU8(dst, slot->kind);
    uint8_t *body = sbufPtr(dst);
    sbufWriteData(dst, slot->payload, slot->length);
    body[2] |= CRSF_SCHEMA_RESULT_REPLAY;
    return MSP_RESULT_ACK;
}

/* ------------------------------------------------------------------------ */

mspResult_e crsfSchemaProcessCommand(int16_t cmdMSP, sbuf_t *src, sbuf_t *dst)
{
    switch (cmdMSP) {
    case MSP2_SCHEMA_HELLO:
        crsfSchemaHello(dst);
        return MSP_RESULT_ACK;

    case MSP2_SCHEMA_CHUNK:
        return crsfSchemaChunk(src, dst);

    case MSP2_SCHEMA_DYNAMIC:
        return crsfSchemaDynamic(dst);

    case MSP2_SCHEMA_VALUE_READ:
        return crsfSchemaValueRead(src, dst);

    case MSP2_SCHEMA_VALUE_WRITE:
        return crsfSchemaValueWrite(src, dst);

    case MSP2_SCHEMA_COMMIT:
        return crsfSchemaCommit(src, dst);

    case MSP2_SCHEMA_WRITE_STATUS:
        return crsfSchemaWriteStatus(src, dst);

    default:
        return MSP_RESULT_CMD_UNKNOWN;
    }
}
