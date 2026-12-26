#include "wire.h"
static const unsigned width[] = {0,  8, 8,  32, 4,  8, 1, 1, 0, 2,
                                 16, 8, 32, 1,  16, 8, 2, 1, 1, 4,
                                 24, 0, 8,  8,  2,  2, 2, 1, 1, 8};
void clear_bytes(void *p, size_t n) {
  volatile byte *b = p;
  while (n--)
    *b++ = 0;
}
void put(byte *p, u64 v, unsigned n) {
  while (n) {
    p[--n] = (byte)v;
    v >>= 8;
  }
}
u64 get(const byte *p, unsigned n) {
  u64 v = 0;
  while (n--)
    v = (v << 8) | *p++;
  return v;
}
void begin(frame *f, unsigned type, bool reply, u64 corr, u64 epoch) {
  clear_bytes(f, sizeof *f);
  f->n = HEAD;
  memcpy(f->data, "XNSU", 4);
  f->data[4] = 2;
  put(f->data + 6, type, 2);
  put(f->data + 8, reply, 2);
  put(f->data + 16, corr, 8);
  put(f->data + 24, epoch, 8);
}
bool blob(frame *f, unsigned tag, const void *src, unsigned n) {
  if (!src || !tag || tag > 29 || n > PAY || f->n < HEAD ||
      f->n + 4 + n > FRAME)
    return false;
  byte *p = f->data + f->n;
  put(p, tag, 2);
  put(p + 2, n, 2);
  memcpy(p + 4, src, n);
  f->n += 4 + n;
  put(f->data + 12, f->n - HEAD, 4);
  return true;
}
bool number(frame *f, unsigned tag, u64 v) {
  if (!tag || tag > 29 || !width[tag] || width[tag] > 8)
    return false;
  byte b[8];
  put(b, v, width[tag]);
  return blob(f, tag, b, width[tag]);
}
bool header(const byte *p, bool reply, size_t *need) {
  u64 len = get(p + 12, 4);
  if (len > PAY)
    return false;
  if (memcmp(p, "XNSU", 4) || p[4] != 2 || p[5] || get(p + 8, 2) != reply ||
      get(p + 10, 2) || !get(p + 16, 8) || !get(p + 24, 8) || !get(p + 6, 2) ||
      get(p + 6, 2) > ACTIVE_NEXT)
    return false;
  *need = HEAD + (size_t)len;
  return true;
}
#define F(n) (1u << (n))
static bool schema(fields *x, unsigned mask, bool reply) {
  unsigned want = 0;
  if ((x->v[22] && !val(x, 22)) || (x->v[23] && !val(x, 23)) ||
      (x->v[29] && !val(x, 29)) || val(x, 27) > 3)
    return false;
  if (reply) {
    if (!x->v[16] || val(x, 16) > 9)
      return false;
    mask ^= F(16);
    if (val(x, 16) == 1)
      return (x->type == NEXT && mask == F(22)) ||
             (x->type == ACTIVE_NEXT && mask == F(23));
    if (val(x, 16))
      return mask == ((x->type == CHECK_PAGE && val(x, 16) == 6) ? F(22) : 0u);
    switch (x->type) {
    case HELLO:
      want = F(1) | F(2) | F(4) | F(29);
      break;
    case REQUEST:
      want = F(10) | F(17);
      break;
    case NEXT:
      want = F(6) | F(7) | F(9) | F(10) | F(11) | F(12) | F(14) | F(20) |
             F(21) | F(22);
      break;
    case QUERY:
      want = F(17) | F(18) | F(24) | F(25) | F(26) | F(27);
      if (val(x, 18) == 3 || val(x, 18) == 4)
        want |= F(19);
      break;
    case CHECK_PAGE:
      want = F(22);
      break;
    case ACTIVE_NEXT:
      want =
          F(10) | F(14) | F(17) | F(21) | F(23) | F(24) | F(25) | F(26) | F(27);
      if (val(x, 17) < 2 || val(x, 17) > 6)
        return false;
      break;
    case STATUS:
      want = F(17) | F(28);
      if (!val(x, 28) || val(x, 28) > 6 ||
          val(x, 17) != (val(x, 28) == 6 ? 1u : 2u))
        return false;
      break;
    default:
      want = F(17);
    }
  } else
    switch (x->type) {
    case HELLO:
      want = F(1) | F(2) | F(3) | F(4);
      break;
    case STATUS:
      break;
    case REQUEST:
      want = F(5) | F(6) | F(7) | F(9);
      break;
    case NEXT:
      return !mask || mask == (F(14) | F(22));
    case CHECK_PAGE:
      return mask == F(22) || mask == (F(14) | F(22));
    case ACTIVE_NEXT:
      return !mask || mask == (F(14) | F(23));
    case DECIDE:
      want = F(10) | F(11) | F(12) | F(13) | F(22);
      break;
    case INPUT:
      want = F(10) | F(15);
      break;
    default:
      want = F(10);
    }
  if (want & F(7)) {
    u64 e = val(x, 6), m = val(x, 7);
    if (!e || e > 3 || !m || m > 2 || (e == 2 && m != 1) ||
        (e == 3 && m != 2) || !val(x, 9))
      return false;
    if (m == 2)
      want |= F(8);
  }
  if (mask != want)
    return false;
  if (x->type == HELLO && (!val(x, 1) || !val(x, 2) || val(x, 4)))
    return false;
  if (x->v[17] && (!val(x, 17) || val(x, 17) > (x->type == STATUS ? 2u : 7u)))
    return false;
  if (x->v[13] && (!val(x, 13) || val(x, 13) > 2))
    return false;
  return val(x, 18) <= 5 && (!x->v[5] || val(x, 5)) &&
         (!x->v[15] || val(x, 15)) && (!x->v[11] || val(x, 11));
}
bool decode(const frame *f, bool reply, fields *x) {
  size_t end;
  if (f->n < HEAD || !header(f->data, reply, &end) || end != f->n ||
      end > FRAME)
    return false;
  *x = (fields){.type = (unsigned)get(f->data + 6, 2),
                .corr = get(f->data + 16, 8),
                .epoch = get(f->data + 24, 8)};
  unsigned prev = 0, count = 0, mask = 0;
  for (size_t i = HEAD; i < end;) {
    if (end - i < 4 || ++count > 16)
      return false;
    unsigned t = (unsigned)get(f->data + i, 2),
             n = (unsigned)get(f->data + i + 2, 2);
    i += 4;
    if (!t || t > 29 || t < prev || !n || n > end - i)
      return false;
    if (t == prev)
      return false;
    if (width[t] ? n != width[t]
                 : (n > (t == 8 ? 256u : 64u) || !utf8(f->data + i, n)))
      return false;
    x->v[t] = f->data + i;
    x->len[t] = n;
    mask |= F(t);
    prev = t;
    i += n;
  }
  return schema(x, mask, reply);
}
