#include "migration.h"
#include "ledger.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

enum {
    MANIFEST_NETWORK = 8,
    MANIFEST_TREASURY = MANIFEST_NETWORK + SW_ID,
    MANIFEST_SEQ = MANIFEST_TREASURY + SW_TREASURY,
    MANIFEST_LEAVES = MANIFEST_SEQ + 4,
    MANIFEST_ROOT = MANIFEST_LEAVES + 4,
    MANIFEST_HISTORY = MANIFEST_ROOT + SW_DIGEST,
    MANIFEST_SIZE = MANIFEST_HISTORY + 2 * SW_ID,
    APPROVAL_SIZE = MANIFEST_SIZE + 4627
};

typedef struct swift_migration_scanner swift_migration_scanner;
swift_migration_scanner *swift_migration_scan(const uint8_t *, const uint8_t *);
int32_t swift_migration_push(swift_migration_scanner *, uint32_t, const uint8_t *, const uint8_t *, size_t);
int32_t swift_migration_manifest(const swift_migration_scanner *, uint8_t *);
void swift_migration_free(swift_migration_scanner *);
int32_t swift_migration_verify(const uint8_t *, const uint8_t *);

typedef struct {
    sqlite3 *db;
    uint8_t network[SW_ID];
    uint8_t root[SW_DIGEST];
    uint8_t history[SW_ID];
    unsigned seq;
    unsigned leaves;
} source_snapshot;

static int read_exact(const char *path, uint8_t *bytes, size_t size) {
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    int ok = fread(bytes, 1, size, file) == size && fgetc(file) == EOF && !ferror(file);
    if (fclose(file) != 0) ok = 0;
    return ok;
}

static int write_new(const char *path, const uint8_t *bytes, size_t size) {
    FILE *file = fopen(path, "wbx");
    if (!file) return 0;
    int ok = fwrite(bytes, 1, size, file) == size;
    if (fclose(file) != 0) ok = 0;
    return ok;
}

static int no_sidecars(const char *path) {
    static const char *suffixes[] = { "-wal", "-shm", "-journal" };
    size_t length = strlen(path);
    if (length > 32768) return 0;
    char *check = malloc(length + 9);
    if (!check) return 0;
    memcpy(check, path, length);
    int ok = 1;
    for (size_t i = 0; ok && i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        struct stat metadata;
        strcpy(check + length, suffixes[i]);
        ok = stat(check, &metadata) != 0 && errno == ENOENT;
    }
    free(check);
    return ok;
}

/* Immutable read-only URI prevents SQLite from recovering or writing source sidecars.
 * The input must be a closed, checkpointed snapshot. */
static char *immutable_uri(const char *path) {
    static const char alphabet[] = "0123456789ABCDEF";
    size_t length = strlen(path);
    if (length == 0 || length > 32768) return NULL;
    char *uri = malloc(3 * length + 26);
    if (!uri) return NULL;
    char *p = uri;
    memcpy(p, "file:", 5);
    p += 5;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)path[i];
#ifdef _WIN32
        if (c == '\\') c = '/';
#endif
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '/' || c == ':' || c == '.' || c == '-' || c == '_') {
            *p++ = (char)c;
        } else {
            *p++ = '%';
            *p++ = alphabet[c >> 4];
            *p++ = alphabet[c & 15];
        }
    }
    strcpy(p, "?mode=ro&immutable=1");
    return uri;
}

static int column_bytes(sqlite3_stmt *q, int pos, uint8_t *out, int len) {
    if (sqlite3_column_type(q, pos) != SQLITE_BLOB || sqlite3_column_bytes(q, pos) != len) return 0;
    const void *blob = sqlite3_column_blob(q, pos);
    if (!blob) return 0;
    memcpy(out, blob, (size_t)len);
    return 1;
}

static int check_schema(sqlite3 *db, int legacy) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "PRAGMA main.user_version", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == (legacy ? 0 : 2);
    sqlite3_finalize(q);
    if (!ok) return 0;
    q = NULL;
    ok = sqlite3_prepare_v2(db, "SELECT count(*) FROM main.sqlite_master WHERE type='table' "
        "AND name IN ('metadata','records') AND sql GLOB 'CREATE TABLE *'", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == 2;
    sqlite3_finalize(q);
    return ok;
}

static int open_snapshot(source_snapshot *out, const char *path, const uint8_t *treasury, int legacy) {
    if (!no_sidecars(path)) return 0;
    char *uri = immutable_uri(path);
    if (!uri) return 0;
    int ok = sqlite3_open_v2(uri, &out->db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL) == SQLITE_OK;
    free(uri);
    if (ok) sqlite3_limit(out->db, SQLITE_LIMIT_LENGTH, SW_MAX_PACKET + 4096);
    ok = ok && sqlite3_db_readonly(out->db, "main") == 1 &&
        sqlite3_exec(out->db, "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN", NULL, NULL, NULL) == SQLITE_OK &&
        check_schema(out->db, legacy);
    sqlite3_stmt *q = NULL;
    uint8_t expected[SW_TREASURY];
    const char *fields = legacy ? "SELECT singleton,network,treasury,tip,leaves,root FROM main.metadata" :
        "SELECT singleton,network,treasury,tip,leaves,root,history FROM main.metadata";
    ok = ok && sqlite3_prepare_v2(out->db, fields, -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW &&
        sqlite3_column_type(q, 0) == SQLITE_INTEGER && sqlite3_column_int(q, 0) == 1 &&
        column_bytes(q, 1, out->network, SW_ID) && column_bytes(q, 2, expected, SW_TREASURY) &&
        memcmp(treasury, expected, SW_TREASURY) == 0 && sqlite3_column_type(q, 3) == SQLITE_INTEGER &&
        sqlite3_column_type(q, 4) == SQLITE_INTEGER && column_bytes(q, 5, out->root, SW_DIGEST) &&
        (legacy || column_bytes(q, 6, out->history, SW_ID));
    if (ok) {
        sqlite3_int64 seq = sqlite3_column_int64(q, 3), leaves = sqlite3_column_int64(q, 4);
        ok = seq >= 0 && seq <= leaves && leaves <= SW_LEGACY_CAPACITY && leaves <= 2 * seq && sqlite3_step(q) == SQLITE_DONE;
        if (ok) { out->seq = (unsigned)seq; out->leaves = (unsigned)leaves; }
    }
    sqlite3_finalize(q);
    return ok;
}

static int records(const source_snapshot *source, const swift_ledger *destination, swift_migration_scanner *scan) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(source->db, "SELECT seq,id,packet FROM main.records ORDER BY seq", -1, &q, NULL) == SQLITE_OK;
    for (unsigned seq = 1; ok && seq <= source->seq; seq++) {
        uint8_t id[SW_ID];
        ok = sqlite3_step(q) == SQLITE_ROW && sqlite3_column_type(q, 0) == SQLITE_INTEGER &&
            sqlite3_column_int64(q, 0) == seq && column_bytes(q, 1, id, SW_ID) && sqlite3_column_type(q, 2) == SQLITE_BLOB;
        if (!ok) break;
        int length = sqlite3_column_bytes(q, 2);
        const uint8_t *packet = sqlite3_column_blob(q, 2);
        if (!packet || length <= 0 || length > SW_MAX_PACKET) { ok = 0; break; }
        if (scan) ok = swift_migration_push(scan, seq, id, packet, (size_t)length);
        if (ok && destination) {
            swift_fields fields;
            unsigned accepted;
            ok = swift_check(packet, (size_t)length, source->network, destination->treasury, &fields) &&
                memcmp(id, fields.id, sizeof(id)) == 0 &&
                ledger_accept(destination, &fields, packet, (size_t)length, &accepted) == 201 && accepted == seq;
        }
    }
    if (ok) ok = sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    return ok;
}

static int source_manifest(const source_snapshot *source, const uint8_t *treasury, int legacy, uint8_t *out) {
    swift_migration_scanner *scan = swift_migration_scan(source->network, treasury);
    uint8_t seq[4], leaves[4];
    ledger_u32(seq, source->seq);
    ledger_u32(leaves, source->leaves);
    int ok = scan && records(source, NULL, scan) && swift_migration_manifest(scan, out) &&
        memcmp(seq, out + MANIFEST_SEQ, sizeof(seq)) == 0 && memcmp(leaves, out + MANIFEST_LEAVES, sizeof(leaves)) == 0 &&
        memcmp(source->root, out + MANIFEST_ROOT, sizeof(source->root)) == 0 &&
        (legacy || memcmp(source->history, out + MANIFEST_HISTORY, sizeof(source->history)) == 0);
    swift_migration_free(scan);
    return ok;
}

static int approved_pair(swift_ledger *ledger, const uint8_t *approval) {
    source_snapshot snapshot = {0};
    uint8_t candidate[MANIFEST_SIZE], root[SW_DIGEST], history[SW_ID], seq[4];
    unsigned tip;
    int ok = no_sidecars(ledger->path) && no_sidecars(ledger->witness) && ledger_validate(ledger) &&
        ledger_checkpoint(ledger, &tip, root, history) &&
        memcmp(root, approval + MANIFEST_ROOT, sizeof(root)) == 0 &&
        memcmp(history, approval + MANIFEST_HISTORY, sizeof(history)) == 0;
    if (!ok) return 0;
    ledger_u32(seq, tip);
    ok = memcmp(seq, approval + MANIFEST_SEQ, sizeof(seq)) == 0 &&
        open_snapshot(&snapshot, ledger->path, ledger->treasury, 0) &&
        source_manifest(&snapshot, ledger->treasury, 0, candidate) &&
        memcmp(approval, candidate, sizeof(candidate)) == 0;
    if (snapshot.db) sqlite3_close(snapshot.db);
    return ok;
}

int migration_command(int argc, char **argv) {
    if (argc < 2) return -1;
    int inspect = strcmp(argv[1], "migration-inspect") == 0;
    int stage = strcmp(argv[1], "migration-stage") == 0;
    int validate = strcmp(argv[1], "migration-validate") == 0;
    if (!(inspect || stage || validate)) return -1;
    if ((inspect && argc != 5) || (stage && argc != 7) || (validate && argc != 6)) {
        fputs("Invalid migration command arguments. Use scripts/migrate-pq.mjs.\n", stderr);
        return 1;
    }

    swift_ledger ledger = {0};
    uint8_t approval[APPROVAL_SIZE], manifest[MANIFEST_SIZE];
    const char *key = inspect ? argv[3] : argv[stage ? 5 : 4];
    int ok = read_exact(key, ledger.treasury, sizeof(ledger.treasury));
    if (!inspect) ok = ok && read_exact(argv[stage ? 6 : 5], approval, sizeof(approval)) &&
        swift_migration_verify(approval, ledger.treasury);
    if (!ok) {
        fputs("Migration treasury key or offline approval is invalid.\n", stderr);
        return 1;
    }

    if (validate) {
        ledger.path = argv[2];
        ledger.witness = argv[3];
        ok = approved_pair(&ledger, approval);
    } else {
        source_snapshot source = {0};
        ok = open_snapshot(&source, argv[2], ledger.treasury, 1) && source_manifest(&source, ledger.treasury, 1, manifest);
        if (ok && inspect) ok = no_sidecars(argv[2]) && write_new(argv[4], manifest, sizeof(manifest));
        if (ok && stage) {
            ledger.path = argv[3];
            ledger.witness = argv[4];
            memcpy(ledger.network, source.network, SW_ID);
            ok = memcmp(approval, manifest, sizeof(manifest)) == 0 && ledger_init_network(&ledger) &&
                records(&source, &ledger, NULL) && approved_pair(&ledger, approval) && no_sidecars(argv[2]);
        }
        if (source.db) sqlite3_close(source.db);
    }
    if (!ok) {
        fputs("Migration stopped. Source, approval or staged ledger and witness did not match.\n", stderr);
        return 1;
    }
    return 0;
}
