#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
enum {
  HEAD = 32,
  PAY = 1024,
  FRAME = 1056,
  HELLO = 1,
  STATUS,
  REQUEST,
  NEXT,
  DECIDE,
  CLAIM,
  QUERY,
  CLOSE_REQ,
  REVOKE,
  INPUT
};
typedef uint64_t u64;
typedef uint8_t byte;
typedef struct {
  byte data[FRAME];
  size_t n;
} frame;
typedef struct {
  unsigned type;
  u64 corr, epoch;
  const byte *v[22];
  unsigned len[22];
} fields;
void clear_bytes(void *, size_t);
void put(byte *, u64, unsigned);
u64 get(const byte *, unsigned);
void begin(frame *, unsigned, bool, u64, u64);
bool blob(frame *, unsigned, const void *, unsigned);
bool number(frame *, unsigned, u64);
bool header(const byte *, bool, size_t *);
bool decode(const frame *, bool, fields *);
bool utf8(const byte *, size_t);
static inline u64 val(const fields *x, unsigned k) {
  return get(x->v[k], x->len[k]);
}
