#include "ledger.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

/* Journal mode DELETE on both files lets SQLite commit the two heads together.
 * Refuse WAL and memory databases, whose cross-file commit is not crash-atomic. */
static int sql(sqlite3 *db, const char *query) {
    return sqlite3_exec(db, query, NULL, NULL, NULL) == SQLITE_OK;
}

static int journal_ok(sqlite3 *db, const char *query) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, query, -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW;
    const unsigned char *value = ok ? sqlite3_column_text(q, 0) : NULL;
    ok = value && strcmp((const char *)value, "delete") == 0;
    sqlite3_finalize(q);
    return ok;
}

static int ordinary_path(const char *path) {
    return path && path[0] && strcmp(path, ":memory:") != 0 && strncmp(path, "file:", 5) != 0;
}

static int create_file(const char *path) {
#ifdef _WIN32
    FILE *file = fopen(path, "wbx");
    return file && fclose(file) == 0;
#else
    int descriptor = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    return descriptor >= 0 && close(descriptor) == 0;
#endif
}

static sqlite3 *ledger_open(const swift_ledger *ledger) {
    sqlite3 *db = NULL;
    sqlite3_stmt *attach = NULL;
    if (!ordinary_path(ledger->path) || !ordinary_path(ledger->witness) ||
        strcmp(ledger->path, ledger->witness) == 0) return NULL;

    /* ATTACH shares READWRITE mode with the main connection. Without CREATE,
       it cannot turn a missing witness into a fresh empty database. */
    int ok = sqlite3_open_v2(ledger->path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK &&
        sqlite3_busy_timeout(db, 5000) == SQLITE_OK &&
        sqlite3_prepare_v2(db, "ATTACH DATABASE ? AS witness", -1, &attach, NULL) == SQLITE_OK &&
        sqlite3_bind_text(attach, 1, ledger->witness, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(attach) == SQLITE_DONE;
    sqlite3_finalize(attach);
    ok = ok && sqlite3_db_readonly(db, "main") == 0 && sqlite3_db_readonly(db, "witness") == 0 &&
        journal_ok(db, "PRAGMA main.journal_mode") && journal_ok(db, "PRAGMA witness.journal_mode") &&
        sql(db, "PRAGMA main.synchronous=FULL") && sql(db, "PRAGMA witness.synchronous=FULL") &&
        sql(db, "PRAGMA trusted_schema=OFF");
    if (!ok) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int blob(sqlite3_stmt *statement, int index, const void *bytes, int size) {
    return sqlite3_bind_blob(statement, index, bytes, size, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int copy_column(sqlite3_stmt *q, int index, uint8_t *output, int len) {
    if (sqlite3_column_type(q, index) != SQLITE_BLOB || sqlite3_column_bytes(q, index) != len) return 0;
    const void *data = sqlite3_column_blob(q, index);
    if (!data) return 0;
    memcpy(output, data, (size_t)len);
    return 1;
}

static int empty_roots(swift_ledger *ledger) {
    memset(ledger->empty[0], 0, SW_DIGEST);
    for (unsigned i = 0; i < SW_EXPANDED_DEPTH; i++) {
        if (!swift_branch(ledger->empty[i], ledger->empty[i], ledger->empty[i + 1])) return 0;
    }
    return 1;
}

static const char metadata_schema[] =
    "CREATE TABLE metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
    " network BLOB NOT NULL, treasury BLOB NOT NULL, tip INTEGER NOT NULL, leaves INTEGER NOT NULL, root BLOB NOT NULL,"
    " history BLOB NOT NULL)";
static const char records_schema[] = "CREATE TABLE records(seq INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, packet BLOB NOT NULL)";
static const char anchors_schema[] = "CREATE TABLE anchors(root BLOB PRIMARY KEY) WITHOUT ROWID";
static const char nullifiers_schema[] = "CREATE TABLE nullifiers(value BLOB PRIMARY KEY) WITHOUT ROWID";
static const char commitments_schema[] = "CREATE TABLE commitments(value BLOB PRIMARY KEY) WITHOUT ROWID";
static const char frontier_schema[] = "CREATE TABLE frontier(level INTEGER PRIMARY KEY, hash BLOB NOT NULL)";
static const char pending_schema[] = "CREATE TABLE pending(singleton INTEGER PRIMARY KEY CHECK(singleton=1), packet BLOB NOT NULL)";
#define CHECKPOINT_SCHEMA "checkpoint(singleton INTEGER PRIMARY KEY CHECK(singleton=1)," \
    " network BLOB NOT NULL, treasury BLOB NOT NULL, tip INTEGER NOT NULL, leaves INTEGER NOT NULL, root BLOB NOT NULL," \
    " history BLOB NOT NULL, authority BLOB)"
#define LEGACY_CHECKPOINT_SCHEMA "checkpoint(singleton INTEGER PRIMARY KEY CHECK(singleton=1)," \
    " network BLOB NOT NULL, treasury BLOB NOT NULL, tip INTEGER NOT NULL, leaves INTEGER NOT NULL, root BLOB NOT NULL, history BLOB NOT NULL)"

static int pin_authority(sqlite3 *db, const witness_remote *remote) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "UPDATE witness.checkpoint SET authority=? WHERE singleton=1 AND authority IS NULL", -1, &q, NULL) == SQLITE_OK &&
        blob(q, 1, remote->key, sizeof(remote->key)) && sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(q);
    return ok;
}

static int initialize_ledger(swift_ledger *ledger, int preserve_network) {
    if (!ordinary_path(ledger->path) || !ordinary_path(ledger->witness) ||
        strcmp(ledger->path, ledger->witness) == 0 || !empty_roots(ledger)) return 0;
    if (ledger->remote) {
        witness_head initial, expected = {0};
        if (!witness_read(ledger->remote, &initial)) return 0;
        memcpy(expected.network, initial.network, SW_ID);
        memcpy(expected.root, ledger->empty[SW_DEPTH], SW_DIGEST);
        if (!witness_matches(&initial, &expected)) return 0;
        memcpy(ledger->network, initial.network, SW_ID);
    } else if (!preserve_network && !swift_network(ledger->network)) return 0;
    if (!create_file(ledger->path)) return 0;
    if (!create_file(ledger->witness)) {
        remove(ledger->path);
        return 0;
    }
    sqlite3 *db = ledger_open(ledger);
    sqlite3_stmt *q = NULL;
    uint8_t history[SW_ID] = {0};
    int ok = db && sql(db, "BEGIN IMMEDIATE") &&
        sql(db, metadata_schema) && sql(db, records_schema) && sql(db, anchors_schema) &&
        sql(db, nullifiers_schema) && sql(db, commitments_schema) && sql(db, frontier_schema) && sql(db, pending_schema) &&
        sql(db, "CREATE TABLE witness." CHECKPOINT_SCHEMA) &&
        sql(db, ledger->remote ? "PRAGMA main.user_version=3" : "PRAGMA main.user_version=2") &&
        sql(db, "PRAGMA witness.user_version=1") &&
        sqlite3_prepare_v2(db, "INSERT INTO main.metadata VALUES(1,?,?,0,0,?,?)", -1, &q, NULL) == SQLITE_OK &&
        blob(q, 1, ledger->network, SW_ID) && blob(q, 2, ledger->treasury, SW_TREASURY) &&
        blob(q, 3, ledger->empty[SW_DEPTH], SW_DIGEST) && blob(q, 4, history, SW_ID) && sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    if (ok) {
        ok = sql(db, "INSERT INTO witness.checkpoint SELECT singleton,network,treasury,tip,leaves,root,history,NULL FROM main.metadata") &&
            (!ledger->remote || pin_authority(db, ledger->remote)) && sql(db, "COMMIT");
    }
    if (db) {
        if (!ok) sql(db, "ROLLBACK");
        sqlite3_close(db);
    }
    return ok;
}

int ledger_init(swift_ledger *ledger) { return initialize_ledger(ledger, 0); }
int ledger_init_network(swift_ledger *ledger) { return !ledger->remote && initialize_ledger(ledger, 1); }

typedef struct {
    unsigned tip;
    unsigned leaves;
    uint8_t root[SW_DIGEST];
    uint8_t history[SW_ID];
} head;

static int read_head(sqlite3 *db, const swift_ledger *ledger, head *result, uint8_t *network_out) {
    sqlite3_stmt *q = NULL;
    uint8_t network[SW_ID], treasury[SW_TREASURY], authority[SW_TREASURY];
#define HEAD_FIELDS "SELECT m.tip,m.leaves,m.root,m.history,m.network,m.treasury,"
#define HEAD_JOIN " FROM main.metadata m JOIN witness.checkpoint w ON m.singleton=w.singleton " \
        "WHERE m.singleton=1 AND m.tip=w.tip AND m.leaves=w.leaves AND m.network=w.network AND m.treasury=w.treasury " \
        "AND m.root=w.root AND m.history=w.history"
    const char *query = ledger->legacy_schema ? HEAD_FIELDS "NULL" HEAD_JOIN : HEAD_FIELDS "w.authority" HEAD_JOIN;
#undef HEAD_FIELDS
#undef HEAD_JOIN
    int ok = sqlite3_prepare_v2(db, query,
        -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW &&
        sqlite3_column_type(q, 0) == SQLITE_INTEGER && sqlite3_column_type(q, 1) == SQLITE_INTEGER &&
        copy_column(q, 2, result->root, SW_DIGEST) && copy_column(q, 3, result->history, SW_ID) &&
        copy_column(q, 4, network, SW_ID) && copy_column(q, 5, treasury, SW_TREASURY) &&
        memcmp(treasury, ledger->treasury, SW_TREASURY) == 0 &&
        (ledger->remote ? copy_column(q, 6, authority, SW_TREASURY) &&
            memcmp(authority, ledger->remote->key, SW_TREASURY) == 0 : sqlite3_column_type(q, 6) == SQLITE_NULL);
    if (ok) {
        sqlite3_int64 seq = sqlite3_column_int64(q, 0), count = sqlite3_column_int64(q, 1);
        ok = seq >= 0 && seq <= count && count <= SW_CAPACITY && count <= 2 * seq &&
            (network_out || memcmp(network, ledger->network, SW_ID) == 0);
        if (ok) {
            result->tip = (unsigned)seq;
            result->leaves = (unsigned)count;
            if (network_out) memcpy(network_out, network, SW_ID);
        }
    }
    sqlite3_finalize(q);
    return ok;
}

static int query_blob(sqlite3 *db, const char *query, const uint8_t *value, int len, unsigned *seq) {
    sqlite3_stmt *q = NULL;
    int status = -1;
    if (sqlite3_prepare_v2(db, query, -1, &q, NULL) == SQLITE_OK && blob(q, 1, value, len)) {
        int step = sqlite3_step(q);
        if (step == SQLITE_ROW) {
            if (seq) *seq = (unsigned)sqlite3_column_int(q, 0);
            status = 1;
        } else if (step == SQLITE_DONE) status = 0;
    }
    sqlite3_finalize(q);
    return status;
}

static int insert_blob(sqlite3 *db, const char *query, const void *value) {
    sqlite3_stmt *q = NULL;
    int status = -1;
    if (sqlite3_prepare_v2(db, query, -1, &q, NULL) == SQLITE_OK && blob(q, 1, value, SW_DIGEST)) {
        switch (sqlite3_step(q)) {
            case SQLITE_DONE: status = 1; break;
            case SQLITE_CONSTRAINT: status = 0; break;
        }
    }
    sqlite3_finalize(q);
    return status;
}

static int append(const swift_ledger *ledger, sqlite3 *db, unsigned index, const uint8_t *leaf, uint8_t *root, int replay) {
    uint8_t value[SW_DIGEST], left[SW_DIGEST];
    memcpy(value, leaf, SW_DIGEST);
    sqlite3_stmt *read = NULL, *write = NULL;
    const char *get = replay ? "SELECT hash FROM temp.frontier WHERE level=?" : "SELECT hash FROM main.frontier WHERE level=?";
    const char *put = replay ? "INSERT OR REPLACE INTO temp.frontier VALUES(?,?)" : "INSERT OR REPLACE INTO main.frontier VALUES(?,?)";
    int ok = sqlite3_prepare_v2(db, get, -1, &read, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, put, -1, &write, NULL) == SQLITE_OK;
    unsigned depth = index < SW_LEGACY_CAPACITY ? SW_DEPTH : index < SW_STAGE_2_CAPACITY ? SW_STAGE_2_DEPTH :
        index < SW_STAGE_3_CAPACITY ? SW_STAGE_3_DEPTH : SW_EXPANDED_DEPTH;
    unsigned previous_depth = index == SW_LEGACY_CAPACITY ? SW_DEPTH : index == SW_STAGE_2_CAPACITY ? SW_STAGE_2_DEPTH :
        index == SW_STAGE_3_CAPACITY ? SW_STAGE_3_DEPTH : 0;
    if (ok && previous_depth) {
        /* The full previous tree is the first left sibling at the new level. */
        ok = sqlite3_bind_int(write, 1, (int)previous_depth) == SQLITE_OK && blob(write, 2, root, SW_DIGEST) &&
            sqlite3_step(write) == SQLITE_DONE;
    }
    for (unsigned level = 0; ok && level < depth; level++, index >>= 1) {
        if (index & 1) {
            ok = sqlite3_reset(read) == SQLITE_OK && sqlite3_bind_int(read, 1, (int)level) == SQLITE_OK &&
                sqlite3_step(read) == SQLITE_ROW && copy_column(read, 0, left, SW_DIGEST) && swift_branch(left, value, value);
        } else {
            ok = sqlite3_reset(write) == SQLITE_OK && sqlite3_bind_int(write, 1, (int)level) == SQLITE_OK &&
                blob(write, 2, value, SW_DIGEST) && sqlite3_step(write) == SQLITE_DONE &&
                swift_branch(value, ledger->empty[level], value);
        }
    }
    if (ok) memcpy(root, value, SW_DIGEST);
    sqlite3_finalize(read);
    sqlite3_finalize(write);
    return ok;
}

static int step(const swift_ledger *ledger, sqlite3 *db, const swift_fields *fields, head *current, int replay) {
    unsigned count = fields->kind == SW_MINT ? 1 : 2;
    if (current->leaves > SW_CAPACITY - count) return 507;
    const char *find_anchor = replay ? "SELECT 1 FROM temp.anchors WHERE root=?" : "SELECT 1 FROM main.anchors WHERE root=?";
    const char *new_nullifier = replay ? "INSERT INTO temp.nullifiers VALUES(?)" : "INSERT INTO main.nullifiers VALUES(?)";
    const char *new_leaf = replay ? "INSERT INTO temp.commitments VALUES(?)" : "INSERT INTO main.commitments VALUES(?)";
    const char *new_anchor = replay ? "INSERT INTO temp.anchors VALUES(?)" : "INSERT INTO main.anchors VALUES(?)";
    if ((fields->kind == SW_SPEND_V3 && current->leaves <= SW_LEGACY_CAPACITY) ||
        (fields->kind == SW_SPEND_V4 && current->leaves <= SW_STAGE_2_CAPACITY) ||
        (fields->kind == SW_SPEND_V5 && current->leaves <= SW_STAGE_3_CAPACITY)) return 409;
    if (fields->kind != SW_MINT) {
        int found = query_blob(db, find_anchor, fields->anchor, SW_DIGEST, NULL);
        if (found != 1) return found == 0 ? 409 : 503;
        for (unsigned i = 0; i < 2; i++) {
            found = insert_blob(db, new_nullifier, fields->nullifiers[i]);
            if (found != 1) return found == 0 ? 409 : 503;
        }
    }
    for (unsigned i = 0; i < count; i++) {
        int found = insert_blob(db, new_leaf, fields->outputs[i]);
        if (found != 1) return found == 0 ? 409 : 503;
        if (!append(ledger, db, current->leaves + i, fields->outputs[i], current->root, replay)) return 503;
    }
    if (insert_blob(db, new_anchor, current->root) != 1) return 503;
    current->leaves += count;
    current->tip++;
    swift_chain(current->history, ledger->network, current->tip, fields->id, current->root, current->history);
    return 201;
}

static int int_result(sqlite3 *db, const char *query, int expected) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, query, -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == expected;
    sqlite3_finalize(q);
    return ok;
}

static int table_matches(sqlite3 *db, const char *query, const char *name, const char *schema) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, query, -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_text(q, 1, name, -1, SQLITE_STATIC) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW;
    const unsigned char *definition = ok ? sqlite3_column_text(q, 0) : NULL;
    ok = definition && strcmp((const char *)definition, schema) == 0;
    sqlite3_finalize(q);
    return ok;
}

static int schemas_match(sqlite3 *db, int version, int legacy) {
    const char *tables = "SELECT sql FROM main.sqlite_master WHERE type='table' AND name=?";
    return int_result(db, "PRAGMA main.user_version", version) && int_result(db, "PRAGMA witness.user_version", 1) &&
        int_result(db, "SELECT count(*) FROM main.sqlite_master WHERE sql IS NOT NULL", legacy ? 6 : 7) &&
        int_result(db, "SELECT count(*) FROM witness.sqlite_master WHERE sql IS NOT NULL", 1) &&
        table_matches(db, tables, "metadata", metadata_schema) && table_matches(db, tables, "records", records_schema) &&
        table_matches(db, tables, "anchors", anchors_schema) && table_matches(db, tables, "nullifiers", nullifiers_schema) &&
        table_matches(db, tables, "commitments", commitments_schema) && table_matches(db, tables, "frontier", frontier_schema) &&
        (legacy || table_matches(db, tables, "pending", pending_schema)) &&
        table_matches(db, "SELECT sql FROM witness.sqlite_master WHERE type='table' AND name=?",
            "checkpoint", legacy ? "CREATE TABLE " LEGACY_CHECKPOINT_SCHEMA : "CREATE TABLE " CHECKPOINT_SCHEMA);
}

static int compare_index(sqlite3 *db, const char *name) {
    char query[220];
    snprintf(query, sizeof(query),
        "SELECT EXISTS(SELECT * FROM main.%s EXCEPT SELECT * FROM temp.%s) "
        "OR EXISTS(SELECT * FROM temp.%s EXCEPT SELECT * FROM main.%s)", name, name, name, name);
    return int_result(db, query, 0);
}

static int replay_records(swift_ledger *ledger, sqlite3 *db, const head *published) {
    if (!sql(db, "CREATE TEMP TABLE anchors(root BLOB PRIMARY KEY) WITHOUT ROWID;"
                 "CREATE TEMP TABLE nullifiers(value BLOB PRIMARY KEY) WITHOUT ROWID;"
                 "CREATE TEMP TABLE commitments(value BLOB PRIMARY KEY) WITHOUT ROWID;"
                 "CREATE TEMP TABLE frontier(level INTEGER PRIMARY KEY, hash BLOB NOT NULL);")) return 0;

    head rebuilt = {0};
    memcpy(rebuilt.root, ledger->empty[SW_DEPTH], SW_DIGEST);
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "SELECT seq,id,packet FROM main.records ORDER BY seq", -1, &q, NULL) == SQLITE_OK;
    while (ok) {
        int row = sqlite3_step(q);
        if (row == SQLITE_DONE) break;
        if (row != SQLITE_ROW || sqlite3_column_int64(q, 0) != (sqlite3_int64)rebuilt.tip + 1 ||
            rebuilt.tip >= published->tip || sqlite3_column_type(q, 2) != SQLITE_BLOB) { ok = 0; break; }
        int len = sqlite3_column_bytes(q, 2);
        const uint8_t *packet = sqlite3_column_blob(q, 2);
        uint8_t id[SW_ID];
        swift_fields fields;
        ok = len > 0 && len <= SW_MAX_PACKET && packet && copy_column(q, 1, id, SW_ID) &&
            swift_check(packet, (size_t)len, ledger->network, ledger->treasury, &fields) &&
            memcmp(id, fields.id, SW_ID) == 0 && step(ledger, db, &fields, &rebuilt, 1) == 201;
    }
    sqlite3_finalize(q);
    return ok && rebuilt.tip == published->tip && rebuilt.leaves == published->leaves &&
        memcmp(rebuilt.root, published->root, SW_DIGEST) == 0 && memcmp(rebuilt.history, published->history, SW_ID) == 0 &&
        compare_index(db, "anchors") && compare_index(db, "nullifiers") &&
        compare_index(db, "commitments") && compare_index(db, "frontier");
}

static int record_transaction(sqlite3 *db, const swift_fields *fields, const uint8_t *packet, size_t length, const head *current) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "INSERT INTO main.records VALUES(?,?,?)", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_int(q, 1, (int)current->tip) == SQLITE_OK && blob(q, 2, fields->id, SW_ID) &&
        blob(q, 3, packet, (int)length) && sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    if (!ok) return 0;

    q = NULL;
    ok = sqlite3_prepare_v2(db, "UPDATE main.metadata SET tip=?,leaves=?,root=?,history=? WHERE singleton=1", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_int(q, 1, (int)current->tip) == SQLITE_OK &&
        sqlite3_bind_int(q, 2, (int)current->leaves) == SQLITE_OK && blob(q, 3, current->root, SW_DIGEST) &&
        blob(q, 4, current->history, SW_ID) && sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(q);
    if (!ok) return 0;

    q = NULL;
    ok = sqlite3_prepare_v2(db, "UPDATE witness.checkpoint SET tip=?,leaves=?,root=?,history=? WHERE singleton=1 AND tip=?", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_int(q, 1, (int)current->tip) == SQLITE_OK && sqlite3_bind_int(q, 2, (int)current->leaves) == SQLITE_OK &&
        blob(q, 3, current->root, SW_DIGEST) && blob(q, 4, current->history, SW_ID) &&
        sqlite3_bind_int(q, 5, (int)current->tip - 1) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(q);
    return ok;
}

static witness_head external_head(const swift_ledger *ledger, const head *current) {
    witness_head snapshot = {0};
    memcpy(snapshot.network, ledger->network, SW_ID);
    snapshot.seq = current->tip;
    snapshot.leaves = current->leaves;
    memcpy(snapshot.root, current->root, SW_DIGEST);
    memcpy(snapshot.history, current->history, SW_ID);
    return snapshot;
}

static int external_matches(const swift_ledger *ledger, const head *current) {
    if (!ledger->remote) return 1;
    witness_head signed_head, local = external_head(ledger, current);
    return witness_read(ledger->remote, &signed_head) && witness_matches(&signed_head, &local);
}

static int stage_packet(sqlite3 *db, const uint8_t *packet, size_t len) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "INSERT INTO main.pending VALUES(1,?)", -1, &q, NULL) == SQLITE_OK &&
        blob(q, 1, packet, (int)len) && sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    return ok;
}

/* The pending packet was committed locally before it could advance the independent witness.
 * Recover it while holding both local writer locks, even after a lost witness response. */
static int reconcile(sqlite3 *db, const swift_ledger *ledger, head *current) {
    if (ledger->legacy_schema) return !ledger->remote;
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(db, "SELECT packet FROM main.pending WHERE singleton=1", -1, &q, NULL) != SQLITE_OK) return 0;
    int row = sqlite3_step(q);
    if (row != SQLITE_ROW) {
        sqlite3_finalize(q);
        return row == SQLITE_DONE && external_matches(ledger, current);
    }
    int length = sqlite3_column_bytes(q, 0);
    const void *saved = sqlite3_column_blob(q, 0);
    uint8_t *packet = ledger->remote && saved && length > 0 && length <= SW_MAX_PACKET ? malloc((size_t)length) : NULL;
    if (packet) memcpy(packet, saved, (size_t)length);
    sqlite3_finalize(q);
    if (!packet) return 0;

    witness_head prior = external_head(ledger, current);
    swift_fields fields;
    int ok = swift_check(packet, (size_t)length, ledger->network, ledger->treasury, &fields) &&
        step(ledger, db, &fields, current, 0) == 201;
    if (ok) {
        witness_head next = external_head(ledger, current);
        ok = witness_advance(ledger->remote, &prior, &next) &&
            record_transaction(db, &fields, packet, (size_t)length, current) &&
            sql(db, "DELETE FROM main.pending WHERE singleton=1") && sqlite3_changes(db) == 1;
    }
    free(packet);
    return ok;
}

static int validate_mode(swift_ledger *ledger, int activate) {
    if (!empty_roots(ledger)) return 0;
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 0;
    head current;
    swift_ledger local = *ledger;
    if (activate) local.remote = NULL;
    int ok = sql(db, "BEGIN IMMEDIATE");
    local.legacy_schema = ok && !local.remote && schemas_match(db, 2, 1);
    ok = ok && (local.legacy_schema || schemas_match(db, local.remote ? 3 : 2, 0)) &&
        read_head(db, &local, &current, ledger->network) && replay_records(ledger, db, &current);
    if (ok && activate) {
        ok = (local.legacy_schema || int_result(db, "SELECT count(*) FROM main.pending", 0)) &&
            external_matches(ledger, &current);
        if (ok && local.legacy_schema) {
            ok = sql(db, pending_schema) && sql(db, "ALTER TABLE witness.checkpoint ADD COLUMN authority BLOB");
        }
        if (ok) ok = pin_authority(db, ledger->remote) && sql(db, "PRAGMA main.user_version=3") && schemas_match(db, 3, 0);
    } else if (ok) {
        ledger->legacy_schema = local.legacy_schema;
        ok = reconcile(db, ledger, &current);
    }
    if (ok) ok = sql(db, "COMMIT");
    if (!ok) sql(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

int ledger_validate(swift_ledger *ledger) { return validate_mode(ledger, 0); }
int ledger_activate(swift_ledger *ledger) { return ledger->remote && validate_mode(ledger, 1); }

static int locate(sqlite3 *db, const swift_fields *fields, unsigned *seq) {
    return query_blob(db, "SELECT seq FROM main.records WHERE id=?", fields->id, SW_ID, seq);
}

static int strict_accept(sqlite3 *db, const swift_ledger *ledger, const swift_fields *fields,
    const uint8_t *packet, size_t length, unsigned *seq) {
    head current, next;
    if (!sql(db, "BEGIN IMMEDIATE") || !read_head(db, ledger, &current, NULL) || !reconcile(db, ledger, &current)) return 503;
    int found = locate(db, fields, seq);
    if (found == 1 && *seq > 0 && *seq <= current.tip) return sql(db, "COMMIT") ? 200 : 503;
    if (found != 0 || !sql(db, "SAVEPOINT proposal")) return 503;
    next = current;
    int status = step(ledger, db, fields, &next, 0);
    if (!sql(db, "ROLLBACK TO proposal") || !sql(db, "RELEASE proposal")) return 503;
    if (status != 201) return sql(db, "COMMIT") ? status : 503;
    if (!stage_packet(db, packet, length) || !sql(db, "COMMIT")) return 503;

    if (!sql(db, "BEGIN IMMEDIATE") || !read_head(db, ledger, &current, NULL) || !reconcile(db, ledger, &current) ||
        locate(db, fields, seq) != 1 || *seq != next.tip || !sql(db, "COMMIT")) return 503;
    return 201;
}

int ledger_accept(const swift_ledger *ledger, const swift_fields *fields, const uint8_t *packet, size_t length, unsigned *seq) {
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 503;
    if (ledger->remote) {
        int status = strict_accept(db, ledger, fields, packet, length, seq);
        sql(db, "ROLLBACK");
        sqlite3_close(db);
        return status;
    }
    int status = 503;
    head current;
    if (sql(db, "BEGIN IMMEDIATE") && read_head(db, ledger, &current, NULL)) {
        int found = locate(db, fields, seq);
        if (found == 1 && *seq > 0 && *seq <= current.tip) status = 200;
        if (found == 0) {
            status = step(ledger, db, fields, &current, 0);
            if (status == 201) {
                if (!record_transaction(db, fields, packet, length, &current) || !sql(db, "COMMIT")) status = 503;
                else *seq = current.tip;
            }
        }
    }
    if (status != 201) sql(db, "ROLLBACK");
    sqlite3_close(db);
    return status;
}

int ledger_checkpoint(const swift_ledger *ledger, unsigned *seq, uint8_t root[SW_DIGEST], uint8_t history[SW_ID]) {
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 0;
    head current;
    int ok = sql(db, "BEGIN") && read_head(db, ledger, &current, NULL) && external_matches(ledger, &current);
    if (ok) {
        *seq = current.tip;
        memcpy(root, current.root, SW_DIGEST);
        memcpy(history, current.history, SW_ID);
    }
    sql(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

void ledger_u32(uint8_t bytes[4], unsigned value) {
    for (unsigned i = 0; i < 4; i++) bytes[i] = (uint8_t)(value >> (i * 8));
}

int ledger_page(const swift_ledger *ledger, unsigned after, uint8_t **result, size_t *size) {
    enum { PAGE_SIZE = 4, HEADER = 8 + SW_DIGEST + SW_ID };
    *result = NULL;
    *size = 0;
    sqlite3 *db = ledger_open(ledger);
    if (!db) return 503;
    uint8_t *page = NULL;
    sqlite3_stmt *q = NULL;
    head current;
    unsigned count = 0;
    size_t offset = HEADER;
    int status = 503;
    if (!sql(db, "BEGIN") || !read_head(db, ledger, &current, NULL) || !external_matches(ledger, &current)) goto finish;
    if (after > current.tip) { status = 409; goto finish; }
    unsigned wanted = current.tip - after < PAGE_SIZE ? current.tip - after : PAGE_SIZE;
    page = malloc(HEADER + wanted * (4 + SW_MAX_PACKET));
    if (!page) goto finish;
    if (sqlite3_prepare_v2(db, "SELECT seq,packet FROM main.records WHERE seq>? ORDER BY seq LIMIT ?", -1, &q, NULL) != SQLITE_OK ||
        sqlite3_bind_int(q, 1, (int)after) != SQLITE_OK || sqlite3_bind_int(q, 2, (int)wanted) != SQLITE_OK) goto finish;
    for (;;) {
        int row = sqlite3_step(q);
        if (row == SQLITE_DONE) break;
        if (row != SQLITE_ROW || count >= wanted || (unsigned)sqlite3_column_int(q, 0) != after + count + 1) goto finish;
        int length = sqlite3_column_bytes(q, 1);
        const void *packet = sqlite3_column_blob(q, 1);
        if (length < 1 || length > SW_MAX_PACKET || !packet) goto finish;
        ledger_u32(page + offset, (unsigned)length);
        memcpy(page + offset + 4, packet, (size_t)length);
        offset += 4 + (size_t)length;
        count++;
    }
    if (count != wanted) goto finish;
    ledger_u32(page, current.tip);
    ledger_u32(page + 4, count);
    memcpy(page + 8, current.root, SW_DIGEST);
    memcpy(page + 8 + SW_DIGEST, current.history, SW_ID);
    *result = page;
    *size = offset;
    status = 200;
finish:
    sqlite3_finalize(q);
    sql(db, "ROLLBACK");
    sqlite3_close(db);
    if (status != 200) free(page);
    return status;
}
