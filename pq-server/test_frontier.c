#include "ledger.c"
#include <stdio.h>

static int expected_root(const swift_ledger *ledger, unsigned old_depth, unsigned new_depth,
    const uint8_t *old_root, const uint8_t *a, const uint8_t *b, uint8_t *expected) {
    uint8_t right[SW_DIGEST];
    if (!swift_branch(a, b ? b : ledger->empty[0], right)) return 0;
    for (unsigned level = 1; level < old_depth; level++) {
        if (!swift_branch(right, ledger->empty[level], right)) return 0;
    }
    if (!swift_branch(old_root, right, expected)) return 0;
    for (unsigned level = old_depth + 1; level < new_depth; level++) {
        if (!swift_branch(expected, ledger->empty[level], expected)) return 0;
    }
    return 1;
}

static int promotion(const swift_ledger *ledger, unsigned old_depth, unsigned new_depth) {
    uint8_t full[SW_DIGEST] = {1}, actual[SW_DIGEST], expected[SW_DIGEST];
    for (unsigned level = 0; level < old_depth; level++) {
        if (!swift_branch(full, full, full)) return 0;
    }
    memcpy(actual, full, sizeof(actual));
    const uint8_t first[SW_DIGEST] = {2}, second[SW_DIGEST] = {3};
    unsigned boundary = 1u << old_depth;
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 0;
    int ok = sql(db, "CREATE TABLE frontier(level INTEGER PRIMARY KEY, hash BLOB NOT NULL)") &&
        append(ledger, db, boundary, first, actual, 0) &&
        expected_root(ledger, old_depth, new_depth, full, first, NULL, expected) &&
        memcmp(actual, expected, sizeof(actual)) == 0 &&
        append(ledger, db, boundary + 1, second, actual, 0) &&
        expected_root(ledger, old_depth, new_depth, full, first, second, expected) &&
        memcmp(actual, expected, sizeof(actual)) == 0;
    sqlite3_close(db);
    if (!ok) fprintf(stderr, "Depth promotion from %u to %u produced an unexpected commitment root.\n", old_depth, new_depth);
    return ok;
}

int main(void) {
    swift_ledger ledger = {0};
    return !(empty_roots(&ledger) && promotion(&ledger, SW_DEPTH, SW_STAGE_2_DEPTH) &&
        promotion(&ledger, SW_STAGE_2_DEPTH, SW_STAGE_3_DEPTH) &&
        promotion(&ledger, SW_STAGE_3_DEPTH, SW_EXPANDED_DEPTH));
}
