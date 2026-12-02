#ifndef SWIFT_LEDGER_H
#define SWIFT_LEDGER_H
#include "protocol.h"
#include "witness.h"
#ifdef _WIN32
#include <winsqlite/winsqlite3.h>
#else
#include <sqlite3.h>
#endif

typedef struct {
    const char *path;
    const char *witness;
    const witness_remote *remote;
    int legacy_schema;
    uint8_t network[SW_ID];
    uint8_t treasury[SW_TREASURY];
    uint8_t empty[SW_EXPANDED_DEPTH + 1][SW_DIGEST];
} swift_ledger;

int ledger_init(swift_ledger *);
int ledger_init_network(swift_ledger *);
int ledger_validate(swift_ledger *);
int ledger_activate(swift_ledger *);
int ledger_checkpoint(const swift_ledger *, unsigned *, uint8_t[SW_DIGEST], uint8_t[SW_ID]);
int ledger_accept(const swift_ledger *, const swift_fields *, const uint8_t *, size_t, unsigned *);
int ledger_page(const swift_ledger *, unsigned, uint8_t **, size_t *);
void ledger_u32(uint8_t[4], unsigned);
#endif
