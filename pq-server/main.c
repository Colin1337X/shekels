#include "ledger.h"
#include "migration.h"
#include "civetweb.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#include <stdatomic.h>
#endif

static volatile sig_atomic_t stopping;
static void stop(int signal_number) { (void)signal_number; stopping = 1; }

enum { WRITE_LIMIT = 2, BODY_TIMEOUT_MS = 15000 };

#ifdef _WIN32
static volatile LONG writes;
static int enter_write(void) {
    if (InterlockedIncrement(&writes) <= WRITE_LIMIT) return 1;
    InterlockedDecrement(&writes);
    return 0;
}
static void exit_write(void) { InterlockedDecrement(&writes); }
static uint64_t monotonic_ms(void) { return GetTickCount64(); }
#else
static atomic_uint writes;
static int enter_write(void) {
    if (atomic_fetch_add_explicit(&writes, 1, memory_order_relaxed) < WRITE_LIMIT) return 1;
    atomic_fetch_sub_explicit(&writes, 1, memory_order_relaxed);
    return 0;
}
static void exit_write(void) { atomic_fetch_sub_explicit(&writes, 1, memory_order_relaxed); }
static uint64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}
#endif

static void hex(char *out, const uint8_t *bytes, size_t len) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2*i] = digits[bytes[i] >> 4];
        out[2*i+1] = digits[bytes[i] & 15];
    }
    out[2*len] = 0;
}

static int respond(struct mg_connection *conn, int status, const char *type, const void *body, size_t length) {
    mg_response_header_start(conn, status);
    mg_response_header_add(conn, "Access-Control-Allow-Origin", "*", -1);
    mg_response_header_add(conn, "Access-Control-Allow-Methods", "GET, POST, OPTIONS", -1);
    mg_response_header_add(conn, "Access-Control-Allow-Headers", "Content-Type", -1);
    mg_response_header_add(conn, "Cache-Control", "no-store", -1);
    mg_response_header_add(conn, "X-Content-Type-Options", "nosniff", -1);
    if (type) mg_response_header_add(conn, "Content-Type", type, -1);
    if (status == 503) mg_response_header_add(conn, "Retry-After", "2", -1);
    char size[32];
    snprintf(size, sizeof(size), "%zu", length);
    mg_response_header_add(conn, "Content-Length", size, -1);
    mg_response_header_send(conn);
    if (length) mg_write(conn, body, length);
    return status;
}

static int error(struct mg_connection *conn, int status, const char *message) {
    char body[200];
    snprintf(body, sizeof(body), "{\"error\":\"%s\"}", message);
    return respond(conn, status, "application/json", body, strlen(body));
}

static int network(struct mg_connection *conn, const swift_ledger *ledger) {
    if (ledger->remote) {
        unsigned seq;
        uint8_t root[SW_DIGEST], history[SW_ID];
        if (!ledger_checkpoint(ledger, &seq, root, history)) return error(conn, 503, "Ledger checkpoint unavailable.");
    }
    char id[2 * SW_ID + 1], key[2 * SW_TREASURY + 1], body[2 * SW_TREASURY + 180];
    hex(id, ledger->network, SW_ID);
    hex(key, ledger->treasury, SW_TREASURY);
    snprintf(body, sizeof(body), "{\"protocol\":2,\"currency\":\"SHKL\",\"network\":\"%s\",\"treasury\":\"%s\"}", id, key);
    return respond(conn, 200, "application/json", body, strlen(body));
}

static int checkpoint(struct mg_connection *conn, const swift_ledger *ledger) {
    unsigned seq;
    uint8_t root[SW_DIGEST], history[SW_ID];
    if (!ledger_checkpoint(ledger, &seq, root, history)) {
        return error(conn, 503, "Ledger checkpoint unavailable.");
    }
    char root_text[2 * SW_DIGEST + 1], history_text[2 * SW_ID + 1], body[256];
    hex(root_text, root, SW_DIGEST);
    hex(history_text, history, SW_ID);
    snprintf(body, sizeof(body), "{\"seq\":%u,\"root\":\"%s\",\"history\":\"%s\"}", seq, root_text, history_text);
    return respond(conn, 200, "application/json", body, strlen(body));
}

static int page(struct mg_connection *conn, const swift_ledger *ledger, const char *query) {
    unsigned after = 0;
    if (query) {
        if (strncmp(query, "after=", 6) != 0 || !query[6]) return error(conn, 400, "Invalid ledger cursor.");
        for (const char *digit = query + 6; *digit; digit++) {
            if (*digit < '0' || *digit > '9' || after > SW_CAPACITY / 10) return error(conn, 400, "Invalid ledger cursor.");
            after = after * 10 + (unsigned)(*digit - '0');
        }
        if (after > SW_CAPACITY) return error(conn, 400, "Invalid ledger cursor.");
    }
    uint8_t *bytes;
    size_t size;
    int status = ledger_page(ledger, after, &bytes, &size);
    if (status == 200) {
        respond(conn, 200, "application/octet-stream", bytes, size);
        free(bytes);
        return status;
    }
    return error(conn, status, status == 409 ? "Ledger cursor exceeds the current tip." : "Ledger temporarily unavailable.");
}

static int submit(struct mg_connection *conn, const swift_ledger *ledger, long long length) {
    const char *type = mg_get_header(conn, "Content-Type");
    if (!type || strcmp(type, "application/octet-stream") != 0 || mg_get_header(conn, "Content-Encoding")) {
        return error(conn, 415, "An uncompressed binary transaction is required.");
    }
    if (length <= 0 || length > SW_MAX_PACKET) return error(conn, 413, "Transaction size is outside the allowed range.");
    size_t size = (size_t)length;
    uint8_t *bytes = malloc(size);
    if (!bytes) return error(conn, 503, "Ledger temporarily unavailable.");
    size_t received = 0;
    uint64_t start = monotonic_ms();
    while (received < size && monotonic_ms() - start < BODY_TIMEOUT_MS) {
        int amount = mg_read(conn, bytes + received, size - received);
        if (amount <= 0) break;
        received += (size_t)amount;
    }
    if (monotonic_ms() - start >= BODY_TIMEOUT_MS) {
        free(bytes);
        return error(conn, 408, "Transaction upload deadline exceeded.");
    }
    swift_fields fields;
    if (received != size || !swift_check(bytes, size, ledger->network, ledger->treasury, &fields)) {
        free(bytes);
        return error(conn, 400, "Invalid transaction authorization.");
    }
    unsigned seq;
    int status = ledger_accept(ledger, &fields, bytes, size, &seq);
    free(bytes);
    if (status == 200 || status == 201) {
        char id[2 * SW_ID + 1], body[128];
        hex(id, fields.id, SW_ID);
        snprintf(body, sizeof(body), "{\"tx\":\"%s\",\"seq\":%u}", id, seq);
        return respond(conn, status, "application/json", body, strlen(body));
    }
    if (status == 409) return error(conn, 409, "Unknown anchor or a commitment or note has already been used.");
    if (status == 507) return error(conn, 507, "The commitment tree is full.");
    return error(conn, 503, "Ledger temporarily unavailable.");
}

static int handle(struct mg_connection *conn, void *data) {
    const struct mg_request_info *req = mg_get_request_info(conn);
    const char *path = req->local_uri;
    const char *method = req->request_method;
    const swift_ledger *ledger = data;
    int is_network = strcmp(path, "/v2/network") == 0;
    int is_page = strcmp(path, "/v2/ledger") == 0;
    int is_submit = strcmp(path, "/v2/transactions") == 0;
    int is_checkpoint = strcmp(path, "/v2/checkpoint") == 0;
    if (!(is_network || is_page || is_submit || is_checkpoint)) return error(conn, 404, "Unknown SWIFT route.");
    if (strcmp(method, "OPTIONS") == 0) return respond(conn, 204, NULL, NULL, 0);
    if (is_network && strcmp(method, "GET") == 0) return network(conn, ledger);
    if (is_page && strcmp(method, "GET") == 0) return page(conn, ledger, req->query_string);
    if (is_checkpoint && strcmp(method, "GET") == 0) return checkpoint(conn, ledger);
    if (is_submit && strcmp(method, "POST") == 0) {
        if (!enter_write()) return error(conn, 503, "Transaction verification is busy.");
        int status = submit(conn, ledger, req->content_length);
        exit_write();
        return status;
    }
    return error(conn, 405, "Method is unavailable on this route.");
}

static int parse_port(const char *port) {
    int value = 0;
    for (const char *p = port; *p; p++) {
        if (*p < '0' || *p > '9' || value > 6553) return 0;
        value = value * 10 + (*p - '0');
    }
    return value <= 65535 ? value : 0;
}

static int read_exact_file(const char *path, void *output, size_t size) {
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    int ok = fread(output, 1, size, file) == size && fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return ok;
}

static int serve_ledger(swift_ledger *ledger, int port) {
    char listener[24];
    snprintf(listener, sizeof(listener), "127.0.0.1:%d", port);
    const char *options[] = {
        "listening_ports", listener, "num_threads", "4", "request_timeout_ms", "15000",
        "enable_keep_alive", "no", NULL
    };
    struct mg_context *server = mg_start(NULL, NULL, options);
    if (!server) { fprintf(stderr, "Cannot bind SWIFT API.\n"); return 1; }
    mg_set_request_handler(server, "/", handle, ledger);
    signal(SIGINT, stop);
    signal(SIGTERM, stop);
    printf("SWIFT-PQ API listening on %s\n", listener);
    fflush(stdout);
    while (!stopping) {
#ifdef _WIN32
        Sleep(100);
#else
        struct timespec delay = {0, 100000000};
        nanosleep(&delay, NULL);
#endif
    }
    mg_stop(server);
    return 0;
}

int main(int argc, char **argv) {
    int authority = witness_command(argc, argv);
    if (authority >= 0) return authority;
    int migration = migration_command(argc, argv);
    if (migration >= 0) return migration;
    int local_init = argc == 5 && strcmp(argv[1], "init-local") == 0;
    int local_serve = (argc == 5 || argc == 6) && strcmp(argv[1], "serve-local") == 0;
    int initialize = local_init || (argc == 5 && strcmp(argv[1], "init") == 0);
    int serve = local_serve || ((argc == 5 || argc == 6) && strcmp(argv[1], "serve") == 0);
    int activate = argc == 5 && strcmp(argv[1], "activate") == 0;
    if (!initialize && !serve && !activate) {
        fprintf(stderr, "Usage: swift-pq-server init DATABASE WITNESS TREASURY_PUBLIC_KEY\n"
                        "       swift-pq-server serve DATABASE WITNESS TREASURY_PUBLIC_KEY [PORT]\n"
                        "       swift-pq-server activate DATABASE WITNESS TREASURY_PUBLIC_KEY\n"
                        "       swift-pq-server init-local|serve-local ... (isolated demos)\n"
                        "       swift-pq-server witness-init|witness-serve ...\n");
        return 1;
    }
    int port = parse_port(argc == 6 ? argv[5] : "1000");
    if (!port) return 1;
    swift_ledger ledger = {.path = argv[2], .witness = argv[3]};
    if (!read_exact_file(argv[4], ledger.treasury, SW_TREASURY)) {
        fprintf(stderr, "Cannot read treasury public key.\n");
        return 1;
    }
    witness_remote remote;
    if (!local_init && !local_serve) {
        if (!witness_config(&remote) || memcmp(remote.key, ledger.treasury, SW_TREASURY) == 0) {
            fprintf(stderr, "Independent witness configuration and a distinct authority key are required.\n");
            return 1;
        }
        ledger.remote = &remote;
    }
    mg_init_library(0);
    if (initialize) {
        int initialized = ledger_init(&ledger);
        mg_exit_library();
        if (!initialized) {
            fprintf(stderr, "Cannot initialize new ledger and witness files.\n");
            return 1;
        }
        puts("Initialized SWIFT-PQ ledger and checkpoint witness.");
        return 0;
    }
    if (activate) {
        int activated = ledger_activate(&ledger);
        mg_exit_library();
        if (!activated) {
            fprintf(stderr, "Cannot activate ledger. Check the validated local and independently witnessed heads.\n");
            return 1;
        }
        puts("Activated independent SWIFT-PQ witness.");
        return 0;
    }
    if (!ledger_validate(&ledger)) {
        fprintf(stderr, "Ledger validation failed. Check the database, matching witness and treasury key.\n");
        mg_exit_library();
        return 1;
    }
    int status = serve_ledger(&ledger, port);
    mg_exit_library();
    return status;
}
