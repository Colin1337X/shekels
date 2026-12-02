/* This separate test executable supplies a synthetic sparse ancestry. Normal
 * startup still replays from genesis and rejects these fixture databases. */
#define main swift_production_main
#include "main.c"
#undef main
#include "ledger.c"

enum { FIXTURE_LEAVES = SW_STAGE_2_CAPACITY - 1, FIXTURE_SEQ = SW_STAGE_2_CAPACITY / 2 };

extern void swift_witness_auth(const uint8_t *, const uint8_t *, size_t, uint8_t *);

static int read_hex(const char *input, uint8_t *bytes, size_t length) {
    const char *digits = "0123456789abcdef";
    if (strlen(input) != length * 2) return 0;
    for (size_t i = 0; i < length; i++) {
        const char *high = strchr(digits, input[2 * i]);
        const char *low = strchr(digits, input[2 * i + 1]);
        if (!high || !low) return 0;
        bytes[i] = (uint8_t)((high - digits) * 16 + (low - digits));
    }
    return 1;
}

static int fixture_head(const uint8_t network[SW_ID], head *initial,
    uint8_t frontier[SW_STAGE_2_DEPTH][SW_DIGEST]) {
    static const uint8_t domain[] = "swift-pq:boundary-fixture:history:v1";
    initial->tip = FIXTURE_SEQ;
    initial->leaves = FIXTURE_LEAVES;
    memset(initial->root, 0, SW_DIGEST);
    memset(frontier[0], 0, SW_DIGEST);
    frontier[0][0] = 1;
    for (unsigned i = 0; i < SW_STAGE_2_DEPTH; i++) {
        if (i && !swift_branch(frontier[i - 1], frontier[i - 1], frontier[i])) return 0;
        if (!swift_branch(frontier[i], initial->root, initial->root)) return 0;
    }
    swift_witness_auth(network, domain, sizeof(domain) - 1, initial->history);
    return 1;
}

static int describe(const char *network_hex, const char *frontier_path) {
    uint8_t network[SW_ID], frontier[SW_STAGE_2_DEPTH][SW_DIGEST];
    head initial;
    if (!read_hex(network_hex, network, sizeof(network)) || !fixture_head(network, &initial, frontier)) return 0;
    FILE *file = fopen(frontier_path, "wbx");
    if (!file) return 0;
    int wrote = fwrite(frontier, 1, sizeof(frontier), file) == sizeof(frontier);
    if (fclose(file) != 0 || !wrote) return 0;

    char root[2 * SW_DIGEST + 1], history[2 * SW_ID + 1], digest[2 * SW_DIGEST + 1];
    hex(root, initial.root, SW_DIGEST);
    hex(history, initial.history, SW_ID);
    printf("{\"network\":\"%s\",\"seq\":%u,\"leaves\":%u,\"root\":\"%s\",\"history\":\"%s\",\"frontier\":[",
        network_hex, initial.tip, initial.leaves, root, history);
    for (unsigned i = 0; i < SW_STAGE_2_DEPTH; i++) {
        hex(digest, frontier[i], SW_DIGEST);
        printf("%s\"%s\"", i ? "," : "", digest);
    }
    return puts("]}") >= 0;
}

static int seed_head(sqlite3 *db, const char *statement, const head *initial) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, statement, -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_int(q, 1, (int)initial->tip) == SQLITE_OK &&
        sqlite3_bind_int(q, 2, (int)initial->leaves) == SQLITE_OK &&
        blob(q, 3, initial->root, SW_DIGEST) && blob(q, 4, initial->history, SW_ID) &&
        sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(q);
    return ok;
}

static int seed_fixture(swift_ledger *ledger, const char *network_hex, const char *root_hex,
    const char *history_hex, const char *frontier_path) {
    uint8_t stored[SW_STAGE_2_DEPTH][SW_DIGEST], frontier[SW_STAGE_2_DEPTH][SW_DIGEST];
    uint8_t root[SW_DIGEST], history[SW_ID];
    head initial;
    if (!read_hex(network_hex, ledger->network, SW_ID) || !read_hex(root_hex, root, SW_DIGEST) ||
        !read_hex(history_hex, history, SW_ID) || !read_exact_file(frontier_path, stored, sizeof(stored)) ||
        !fixture_head(ledger->network, &initial, frontier) || memcmp(stored, frontier, sizeof(frontier)) != 0 ||
        memcmp(root, initial.root, SW_DIGEST) != 0 || memcmp(history, initial.history, SW_ID) != 0 ||
        !external_matches(ledger, &initial)) return 0;

    swift_ledger local = *ledger;
    local.remote = NULL;
    if (!ledger_init_network(&local)) return 0;
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 0;
    sqlite3_stmt *q = NULL;
    int ok = sql(db, "BEGIN IMMEDIATE") &&
        seed_head(db, "UPDATE main.metadata SET tip=?,leaves=?,root=?,history=? WHERE singleton=1", &initial) &&
        seed_head(db, "UPDATE witness.checkpoint SET tip=?,leaves=?,root=?,history=? WHERE singleton=1", &initial) &&
        insert_blob(db, "INSERT INTO main.anchors VALUES(?)", initial.root) == 1 &&
        sqlite3_prepare_v2(db, "INSERT INTO main.frontier VALUES(?,?)", -1, &q, NULL) == SQLITE_OK;
    for (unsigned i = 0; ok && i < SW_STAGE_2_DEPTH; i++) {
        ok = sqlite3_reset(q) == SQLITE_OK && sqlite3_bind_int(q, 1, (int)i) == SQLITE_OK &&
            blob(q, 2, frontier[i], SW_DIGEST) && sqlite3_step(q) == SQLITE_DONE;
    }
    sqlite3_finalize(q);
    ok = ok && pin_authority(db, ledger->remote) && sql(db, "PRAGMA main.user_version=3") && sql(db, "COMMIT");
    if (!ok) sql(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

static int fresh_fixture(swift_ledger *ledger) {
    if (!empty_roots(ledger)) return 0;
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 0;
    head current, expected;
    uint8_t frontier[SW_STAGE_2_DEPTH][SW_DIGEST];
    int ok = sql(db, "BEGIN") && schemas_match(db, 3, 0) &&
        read_head(db, ledger, &current, ledger->network) && fixture_head(ledger->network, &expected, frontier) &&
        current.tip == expected.tip && current.leaves == expected.leaves &&
        memcmp(current.root, expected.root, SW_DIGEST) == 0 && memcmp(current.history, expected.history, SW_ID) == 0 &&
        int_result(db, "SELECT count(*) FROM main.records", 0) && int_result(db, "SELECT count(*) FROM main.pending", 0) &&
        int_result(db, "SELECT count(*) FROM main.frontier", SW_STAGE_2_DEPTH) &&
        int_result(db, "SELECT count(*) FROM main.commitments", 0) && int_result(db, "SELECT count(*) FROM main.nullifiers", 0) &&
        int_result(db, "SELECT count(*) FROM main.anchors", 1) &&
        query_blob(db, "SELECT 1 FROM main.anchors WHERE root=?", expected.root, SW_DIGEST, NULL) == 1;
    sqlite3_stmt *q = NULL;
    ok = ok && sqlite3_prepare_v2(db, "SELECT hash FROM main.frontier WHERE level=?", -1, &q, NULL) == SQLITE_OK;
    for (unsigned i = 0; ok && i < SW_STAGE_2_DEPTH; i++) {
        uint8_t digest[SW_DIGEST];
        ok = sqlite3_reset(q) == SQLITE_OK && sqlite3_bind_int(q, 1, (int)i) == SQLITE_OK &&
            sqlite3_step(q) == SQLITE_ROW && copy_column(q, 0, digest, SW_DIGEST) &&
            memcmp(digest, frontier[i], SW_DIGEST) == 0;
    }
    sqlite3_finalize(q);
    ok = ok && external_matches(ledger, &current);
    sql(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "describe") == 0) return !describe(argv[2], argv[3]);
    int init = argc == 9 && strcmp(argv[1], "init") == 0;
    int port = argc == 6 && strcmp(argv[1], "serve") == 0 ? parse_port(argv[5]) : 0;
    if (!init && !port) {
        fprintf(stderr, "Usage: swift-pq-boundary-fixture describe NETWORK_HEX FRONTIER_BINARY\n"
            "       swift-pq-boundary-fixture init DATABASE LOCAL_WITNESS TREASURY_KEY NETWORK_HEX ROOT_HEX HISTORY_HEX FRONTIER_BINARY\n"
            "       swift-pq-boundary-fixture serve DATABASE LOCAL_WITNESS TREASURY_KEY PORT\n");
        return 1;
    }
    witness_remote remote;
    swift_ledger ledger = {.path = argv[2], .witness = argv[3], .remote = &remote};
    if (!read_exact_file(argv[4], ledger.treasury, SW_TREASURY) || !witness_config(&remote) ||
        memcmp(remote.key, ledger.treasury, SW_TREASURY) == 0) return 1;
    mg_init_library(0);
    int status = 1;
    if (init && seed_fixture(&ledger, argv[5], argv[6], argv[7], argv[8])) status = 0;
    if (!init && fresh_fixture(&ledger)) status = serve_ledger(&ledger, port);
    if (status) fprintf(stderr, "Boundary fixture initialization or validation failed. Use freshly initialized disposable files.\n");
    mg_exit_library();
    return status;
}
