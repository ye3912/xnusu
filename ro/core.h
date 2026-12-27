#pragma once
#include "xnusu/recovery.h"
#include <sys/types.h>
#include <signal.h>

typedef struct {
    uint64_t boot, epoch, instance, provider;
    bool build, endpoint, service, exclusive;
} domain;
typedef struct {
    xr_disk disk;
    uint64_t revision, after, seq;
    int head;
    bool anchor, digest, lists, transaction, prepared, owned;
} snapshot;
typedef struct { uint64_t history; bool invalid; } view;
typedef struct {
    int fd;
    uint64_t key, subscription, end, due;
    size_t rx, tx;
    unsigned char data[9], reply[8];
    bool done, reading, writing, dead, retired;
} client;
typedef enum { WAIT_RX, WANT_TX, DROP } action;
bool domain_ok(domain);
bool token_ok(int,int,size_t);
bool present(int,int,uint64_t,uint64_t);
bool update(view *,bool,bool);
bool project(const snapshot *,view *,uint64_t *);
action incoming(client *,ssize_t,uint64_t);
action written(client *,ssize_t,int);
bool output_ok(const client *,uint64_t,bool);
bool sample(uint64_t *,uint64_t,uint32_t,uint32_t,uint64_t *);
typedef enum { MASK, HANDLER, REGISTER_SIGNALS, PENDING_SIGNALS, UNMASK, LATCH } phase;
bool startup(bool (*)(void *,phase),void *);
