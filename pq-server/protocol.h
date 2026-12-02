#ifndef SWIFT_PQ_H
#define SWIFT_PQ_H
#include <stddef.h>
#include <stdint.h>

enum {
    SW_ID = 32, SW_DIGEST = 48, SW_TREASURY = 2592, SW_DEPTH = 16,
    SW_STAGE_2_DEPTH = 20, SW_STAGE_3_DEPTH = 24, SW_EXPANDED_DEPTH = 28,
    SW_LEGACY_CAPACITY = 1 << SW_DEPTH, SW_STAGE_2_CAPACITY = 1 << SW_STAGE_2_DEPTH,
    SW_STAGE_3_CAPACITY = 1 << SW_STAGE_3_DEPTH, SW_CAPACITY = 1 << SW_EXPANDED_DEPTH,
    SW_MINT = 1, SW_SPEND = 2, SW_SPEND_V3 = 3, SW_SPEND_V4 = 4, SW_SPEND_V5 = 5,
    SW_MAX_PACKET = 1048576 + 33 + 3 * SW_DIGEST + 2 * (SW_DIGEST + 1568 + 12 + 84 + 16)
};

typedef struct {
    uint8_t kind;
    uint8_t id[SW_ID];
    uint8_t anchor[SW_DIGEST];
    uint8_t nullifiers[2][SW_DIGEST];
    uint8_t outputs[2][SW_DIGEST];
} swift_fields;

int32_t swift_check(const uint8_t *, size_t, const uint8_t *, const uint8_t *, swift_fields *);
int32_t swift_branch(const uint8_t *, const uint8_t *, uint8_t *);
int32_t swift_network(uint8_t *);
void swift_chain(const uint8_t *, const uint8_t *, uint32_t, const uint8_t *, const uint8_t *, uint8_t *);
#endif
