#include "witness.h"
#include "ledger.h"
#include "civetweb.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

enum {
    SIGNATURE_BYTES = 4627,
    HEAD_BYTES = SW_ID + 8 + SW_DIGEST + SW_ID,
    REQUEST_BODY = 1 + SW_ID + 2 * HEAD_BYTES,
    REQUEST_BYTES = REQUEST_BODY + SW_ID,
    RESPONSE_BODY = 1 + SW_ID + HEAD_BYTES,
    RESPONSE_BYTES = RESPONSE_BODY + SIGNATURE_BYTES,
    REQUEST_READ = 0, REQUEST_ADVANCE = 1
};
static const char authority_path[] = "/v1/witness";
static const char authority_schema[] = "CREATE TABLE authority(singleton INTEGER PRIMARY KEY "
    "CHECK(singleton=1), head BLOB NOT NULL)";

extern void swift_witness_auth(const uint8_t *, const uint8_t *, size_t, uint8_t *);
extern int32_t swift_witness_sign(const uint8_t *, const uint8_t *, size_t, uint8_t *);
extern int32_t swift_witness_verify(const uint8_t *, const uint8_t *, size_t, const uint8_t *);
extern int32_t swift_witness_exchange(uint16_t, const uint8_t *, size_t, uint8_t *, size_t);

static void wipe(uint8_t *bytes, size_t len) {
    volatile uint8_t *pointer = bytes;
    for (size_t i = 0; i < len; i++) pointer[i] = 0;
}

static int constant_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile unsigned diff = 0;
    for (size_t i = 0; i < len; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

static int number(const char *text, unsigned max, unsigned *value) {
    if (!text || !text[0]) return 0;
    unsigned out = 0;
    for (; *text; text++) {
        if (*text < '0' || *text > '9' || out > max / 10) return 0;
        out = out * 10 + (unsigned)(*text - '0');
        if (out > max) return 0;
    }
    *value = out;
    return 1;
}

static int from_hex(const char *input, uint8_t *out, size_t len) {
    if (strlen(input) != len * 2) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned value = 0;
        for (size_t j = 0; j < 2; j++) {
            char c = input[i * 2 + j];
            if (c >= '0' && c <= '9') value = value * 16 + (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') value = value * 16 + (unsigned)(c - 'a' + 10);
            else return 0;
        }
        out[i] = (uint8_t)value;
    }
    return 1;
}

static int read_file(const char *path, uint8_t *out, size_t len) {
    FILE *f = path ? fopen(path, "rb") : NULL;
    if (!f) return 0;
    int ok = fread(out, 1, len, f) == len && fgetc(f) == EOF && !ferror(f);
    fclose(f);
    return ok;
}

int witness_config(witness_remote *remote) {
    const char *host = getenv("SWIFT_WITNESS_HOST");
    unsigned port;
    if ((host && strcmp(host, "127.0.0.1") != 0) ||
        !number(getenv("SWIFT_WITNESS_PORT"), 65535, &port) || !port ||
        !read_file(getenv("SWIFT_WITNESS_PUBLIC_KEY"), remote->key, sizeof(remote->key)) ||
        !read_file(getenv("SWIFT_WITNESS_WRITER_TOKEN"), remote->token, sizeof(remote->token))) {
        wipe(remote->token, sizeof(remote->token));
        return 0;
    }
    remote->port = (int)port;
    return 1;
}

static void encode(const witness_head *head, uint8_t out[HEAD_BYTES]) {
    memcpy(out, head->network, SW_ID);
    ledger_u32(out + SW_ID, head->seq);
    ledger_u32(out + SW_ID + 4, head->leaves);
    memcpy(out + SW_ID + 8, head->root, SW_DIGEST);
    memcpy(out + SW_ID + 8 + SW_DIGEST, head->history, SW_ID);
}

static unsigned read_u32(const uint8_t *bytes) {
    unsigned value = 0;
    for (unsigned i = 0; i < 4; i++) value |= (unsigned)bytes[i] << (i * 8);
    return value;
}

static int decode(witness_head *head, const uint8_t in[HEAD_BYTES]) {
    memcpy(head->network, in, SW_ID);
    head->seq = read_u32(in + SW_ID);
    head->leaves = read_u32(in + SW_ID + 4);
    memcpy(head->root, in + SW_ID + 8, SW_DIGEST);
    memcpy(head->history, in + SW_ID + 8 + SW_DIGEST, SW_ID);
    return head->seq <= head->leaves && head->leaves <= SW_CAPACITY && head->leaves <= 2 * head->seq;
}

int witness_matches(const witness_head *a, const witness_head *b) {
    return a->seq == b->seq && a->leaves == b->leaves && memcmp(a->network, b->network, SW_ID) == 0 &&
        memcmp(a->root, b->root, SW_DIGEST) == 0 && memcmp(a->history, b->history, SW_ID) == 0;
}

static int exchange(const witness_remote *remote, const witness_head *prior, const witness_head *next, witness_head *current) {
    uint8_t request[REQUEST_BYTES] = {0}, response[RESPONSE_BYTES];
    request[0] = next ? REQUEST_ADVANCE : REQUEST_READ;
    if (!swift_network(request + 1)) return 0;
    if (next) {
        encode(prior, request + 1 + SW_ID);
        encode(next, request + 1 + SW_ID + HEAD_BYTES);
    }
    swift_witness_auth(remote->token, request, REQUEST_BODY, request + REQUEST_BODY);
    return swift_witness_exchange((uint16_t)remote->port, request, sizeof(request), response, sizeof(response)) &&
        response[0] == 1 && constant_equal(request + 1, response + 1, SW_ID) &&
        swift_witness_verify(remote->key, response, RESPONSE_BODY, response + RESPONSE_BODY) &&
        decode(current, response + 1 + SW_ID);
}

int witness_read(const witness_remote *remote, witness_head *current) {
    return exchange(remote, NULL, NULL, current);
}

int witness_advance(const witness_remote *remote, const witness_head *prior, const witness_head *next) {
    witness_head current;
    return exchange(remote, prior, next, &current) && witness_matches(&current, next);
}

typedef struct {
    const char *path;
    uint8_t seed[SW_ID];
    uint8_t token[SW_ID];
} authority;

static sqlite3 *open_db(const char *path) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
        sqlite3_busy_timeout(db, 1500) != SQLITE_OK ||
        sqlite3_exec(db, "PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF", NULL, NULL, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int run(sqlite3 *db, const char *query) {
    return sqlite3_exec(db, query, NULL, NULL, NULL) == SQLITE_OK;
}

static int read_head(sqlite3 *db, witness_head *head) {
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(db, "SELECT head FROM authority WHERE singleton=1", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW && sqlite3_column_bytes(q, 0) == HEAD_BYTES &&
        sqlite3_column_type(q, 0) == SQLITE_BLOB && decode(head, sqlite3_column_blob(q, 0));
    sqlite3_finalize(q);
    return ok;
}

static int validate_authority(const authority *state) {
    sqlite3 *db = open_db(state->path);
    if (!db) return 0;
    sqlite3_stmt *q = NULL;
    int ok = run(db, "BEGIN") && sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == 1;
    sqlite3_finalize(q);
    q = NULL;
    if (ok) {
        ok = sqlite3_prepare_v2(db, "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL", -1, &q, NULL) == SQLITE_OK &&
            sqlite3_step(q) == SQLITE_ROW;
        const unsigned char *definition = ok ? sqlite3_column_text(q, 0) : NULL;
        ok = definition && strcmp((const char *)definition, authority_schema) == 0 && sqlite3_step(q) == SQLITE_DONE;
    }
    sqlite3_finalize(q);
    witness_head head;
    ok = ok && read_head(db, &head);
    run(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

static int save_head(sqlite3 *db, const witness_head *head, int create) {
    sqlite3_stmt *q = NULL;
    uint8_t bytes[HEAD_BYTES];
    encode(head, bytes);
    int ok = sqlite3_prepare_v2(db, create ? "INSERT INTO authority VALUES(1,?)" :
            "UPDATE authority SET head=? WHERE singleton=1", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(q, 1, bytes, sizeof(bytes), SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1;
    sqlite3_finalize(q);
    return ok;
}

static int authority_advance(const authority *state, const witness_head *prior, const witness_head *next, witness_head *current) {
    sqlite3 *db = open_db(state->path);
    if (!db) return 0;
    int ok = run(db, next ? "BEGIN IMMEDIATE" : "BEGIN") && read_head(db, current);
    if (ok && next) {
        ok = memcmp(prior->network, next->network, SW_ID) == 0 && next->seq == prior->seq + 1 &&
            next->leaves > prior->leaves && next->leaves <= prior->leaves + 2;
        if (ok && witness_matches(current, prior)) {
            ok = save_head(db, next, 0);
            if (ok) *current = *next;
        }
        ok = ok && witness_matches(current, next);
    }
    if (ok) ok = run(db, "COMMIT");
    if (!ok) run(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

static int reply(struct mg_connection *connection, int status, const uint8_t *body, size_t len) {
    mg_response_header_start(connection, status);
    char size[20];
    snprintf(size, sizeof(size), "%zu", len);
    mg_response_header_add(connection, "Content-Length", size, -1);
    mg_response_header_add(connection, "Content-Type", "application/octet-stream", -1);
    mg_response_header_add(connection, "Cache-Control", "no-store", -1);
    mg_response_header_send(connection);
    if (len) mg_write(connection, body, len);
    return status;
}

static int request_handler(struct mg_connection *connection, void *data) {
    const authority *state = data;
    const struct mg_request_info *info = mg_get_request_info(connection);
    if (strcmp(info->local_uri, authority_path) != 0) return reply(connection, 404, NULL, 0);
    const char *type = mg_get_header(connection, "Content-Type");
    if (strcmp(info->request_method, "POST") != 0 || info->content_length != REQUEST_BYTES || !type ||
        strcmp(type, "application/octet-stream") != 0 || mg_get_header(connection, "Content-Encoding")) {
        return reply(connection, 400, NULL, 0);
    }
    uint8_t request[REQUEST_BYTES], desired[SW_ID];
    size_t received = 0;
    while (received < REQUEST_BYTES) {
        int read = mg_read(connection, request + received, REQUEST_BYTES - received);
        if (read <= 0) return reply(connection, 400, NULL, 0);
        received += (size_t)read;
    }
    swift_witness_auth(state->token, request, REQUEST_BODY, desired);
    int authenticated = constant_equal(desired, request + REQUEST_BODY, SW_ID);
    wipe(desired, sizeof(desired));
    if (!authenticated) return reply(connection, 403, NULL, 0);
    witness_head prior, next, head;
    if (request[0] == REQUEST_READ) {
        if (!authority_advance(state, NULL, NULL, &head)) return reply(connection, 503, NULL, 0);
    } else if (request[0] == REQUEST_ADVANCE) {
        if (!decode(&prior, request + 1 + SW_ID) || !decode(&next, request + 1 + SW_ID + HEAD_BYTES) ||
            !authority_advance(state, &prior, &next, &head)) return reply(connection, 409, NULL, 0);
    } else return reply(connection, 400, NULL, 0);
    uint8_t response[RESPONSE_BYTES] = {1};
    memcpy(response + 1, request + 1, SW_ID);
    encode(&head, response + 1 + SW_ID);
    if (!swift_witness_sign(state->seed, response, RESPONSE_BODY, response + RESPONSE_BODY)) {
        return reply(connection, 503, NULL, 0);
    }
    return reply(connection, 200, response, sizeof(response));
}

static int initialize(const char *path, const witness_head *head) {
    if (!path[0] || strcmp(path, ":memory:") == 0 || strncmp(path, "file:", 5) == 0) return 0;
    FILE *fresh = fopen(path, "wbx");
    if (!fresh || fclose(fresh) != 0) return 0;
    sqlite3 *db = open_db(path);
    if (!db) return 0;
    int ok = run(db, "BEGIN IMMEDIATE") && run(db, authority_schema) && run(db, "PRAGMA user_version=1") &&
        save_head(db, head, 1) && run(db, "COMMIT");
    if (!ok) run(db, "ROLLBACK");
    sqlite3_close(db);
    return ok;
}

static volatile sig_atomic_t stopping;
static void stop(int signum) { (void)signum; stopping = 1; }

static int serve(authority *state, unsigned port) {
    if (!validate_authority(state)) return 0;
    char listener[24];
    snprintf(listener, sizeof(listener), "127.0.0.1:%u", port);
    const char *options[] = {"listening_ports", listener, "num_threads", "4",
        "request_timeout_ms", "2500", "enable_keep_alive", "no", NULL};
    mg_init_library(0);
    struct mg_context *context = mg_start(NULL, NULL, options);
    if (!context) { mg_exit_library(); return 0; }
    mg_set_request_handler(context, "/", request_handler, state);
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    printf("SWIFT-PQ witness listening on %s\n", listener);
    fflush(stdout);
    while (!stopping) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    mg_stop(context);
    mg_exit_library();
    return 1;
}

int witness_command(int argc, char **argv) {
    if (argc < 2) return -1;
    if (strcmp(argv[1], "witness-init") == 0) {
        witness_head head = {0};
        int ok = (argc == 4 || argc == 8) && from_hex(argv[3], head.network, SW_ID);
        if (ok && argc == 4) {
            for (unsigned i = 0; ok && i < SW_DEPTH; i++) ok = swift_branch(head.root, head.root, head.root) != 0;
        } else if (ok) {
            ok = number(argv[4], SW_CAPACITY, &head.seq) && number(argv[5], SW_CAPACITY, &head.leaves) &&
                head.seq > 0 && head.seq <= head.leaves && head.leaves <= 2 * head.seq &&
                from_hex(argv[6], head.root, SW_DIGEST) && from_hex(argv[7], head.history, SW_ID);
        }
        if (!ok || !initialize(argv[2], &head)) {
            fprintf(stderr, "Cannot initialize witness. Usage: witness-init DATABASE NETWORK_HEX [SEQ LEAVES ROOT_HEX HISTORY_HEX]\n");
            return 1;
        }
        puts("Initialized independent SWIFT-PQ witness.");
        return 0;
    }
    if (strcmp(argv[1], "witness-serve") == 0) {
        authority state = {0};
        unsigned port = 1002;
        int ok = (argc == 5 || argc == 6) && (argc != 6 || number(argv[5], 65535, &port)) && port &&
            read_file(argv[3], state.seed, SW_ID) && read_file(argv[4], state.token, SW_ID);
        if (ok) {
            state.path = argv[2];
            ok = serve(&state, port);
        }
        wipe(state.seed, sizeof(state.seed));
        wipe(state.token, sizeof(state.token));
        if (!ok) fprintf(stderr, "Cannot serve witness. Usage: witness-serve DATABASE SIGNING_SEED WRITER_TOKEN [PORT]\n");
        return ok ? 0 : 1;
    }
    return -1;
}
