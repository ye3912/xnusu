#include "wire.h"
bool utf8(const byte *p, size_t n) {
  while (n) {
    unsigned x = *p++;
    n--;
    unsigned k = 0, min = 0;
    if (x >= 128) {
      if (x < 194 || x > 244)
        return false;
      if (x < 224) {
        k = 1;
        min = 128;
        x &= 31;
      } else if (x < 240) {
        k = 2;
        min = 2048;
        x &= 15;
      } else {
        k = 3;
        min = 65536;
        x &= 7;
      }
      if (n < k)
        return false;
      n -= k;
      while (k--) {
        unsigned b = *p++;
        if ((b & 192) != 128)
          return false;
        x = (x << 6) | (b & 63);
      }
      if (x < min || x > 0x10ffff)
        return false;
    }
    if (x >= 0xd800 && x <= 0xdfff)
      return false;
    if (x < 32 || (x >= 127 && x <= 159) || x == 0x61c || x == 0x200b ||
        x == 0x200e || x == 0x200f || (x >= 0x2028 && x <= 0x202e) ||
        (x >= 0x2066 && x <= 0x2069) || x == 0xfeff ||
        (x >= 0xfdd0 && x <= 0xfdef) || (x & 65535) >= 65534)
      return false;
  }
  return true;
}
