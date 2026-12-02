#ifndef SWIFT_EXTERNAL_WITNESS_H
#define SWIFT_EXTERNAL_WITNESS_H
#include "protocol.h"

typedef struct {
    uint8_t network[SW_ID];
    unsigned seq;
    unsigned leaves;
    uint8_t root[SW_DIGEST];
    uint8_t history[SW_ID];
} witness_head;

typedef struct {
    int port;
    uint8_t key[SW_TREASURY];
    uint8_t token[SW_ID];
} witness_remote;

int witness_command(int argc, char **argv);
int witness_config(witness_remote *);
int witness_matches(const witness_head *, const witness_head *);
int witness_read(const witness_remote *, witness_head *);
int witness_advance(const witness_remote *, const witness_head *, const witness_head *);
#endif
