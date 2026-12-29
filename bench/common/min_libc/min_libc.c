/* bench/common/min_libc/min_libc.c -- 极简裸机 C 基础库（无 OS / 无 newlib 依赖）
 *
 * 供 Embench-IoT 与 CoreMark 等裸机 C 基准共用。
 * 编译时配合 -ffreestanding -fno-tree-loop-distribute-patterns，防止编译器将循环反向优化为对自身的递归调用。
 */

#include <stddef.h>
#include <stdint.h>
#include "string.h"
#include "stdlib.h"

typedef uint32_t __attribute__((may_alias)) u32_alias_t;

void *memcpy(void *dest, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;
  if (n >= 4u && ((((uintptr_t)d ^ (uintptr_t)s) & 3u) == 0u)) {
    while (((uintptr_t)d & 3u) != 0u) {
      *d++ = *s++;
      n--;
    }
    u32_alias_t *dw = (u32_alias_t *)d;
    const u32_alias_t *sw = (const u32_alias_t *)s;
    while (n >= 16u) {
      dw[0] = sw[0];
      dw[1] = sw[1];
      dw[2] = sw[2];
      dw[3] = sw[3];
      dw += 4;
      sw += 4;
      n -= 16u;
    }
    while (n >= 4u) {
      *dw++ = *sw++;
      n -= 4u;
    }
    d = (unsigned char *)dw;
    s = (const unsigned char *)sw;
  }
  while (n--) {
    *d++ = *s++;
  }
  return dest;
}

void *memmove(void *dest, const void *src, size_t n) {
  unsigned char *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;
  if (d == s || n == 0u) {
    return dest;
  }
  if (d < s) {
    if (n >= 4u && ((((uintptr_t)d ^ (uintptr_t)s) & 3u) == 0u)) {
      while (((uintptr_t)d & 3u) != 0u) {
        *d++ = *s++;
        n--;
      }
      u32_alias_t *dw = (u32_alias_t *)d;
      const u32_alias_t *sw = (const u32_alias_t *)s;
      while (n >= 4u) {
        *dw++ = *sw++;
        n -= 4u;
      }
      d = (unsigned char *)dw;
      s = (const unsigned char *)sw;
    }
    while (n--) {
      *d++ = *s++;
    }
  } else {
    d += n;
    s += n;
    if (n >= 4u && ((((uintptr_t)d ^ (uintptr_t)s) & 3u) == 0u)) {
      while (((uintptr_t)d & 3u) != 0u) {
        *--d = *--s;
        n--;
      }
      u32_alias_t *dw = (u32_alias_t *)d;
      const u32_alias_t *sw = (const u32_alias_t *)s;
      while (n >= 4u) {
        *--dw = *--sw;
        n -= 4u;
      }
      d = (unsigned char *)dw;
      s = (const unsigned char *)sw;
    }
    while (n--) {
      *--d = *--s;
    }
  }
  return dest;
}

void *memset(void *s, int c, size_t n) {
  unsigned char *p = (unsigned char *)s;
  unsigned char v = (unsigned char)c;
  if (n >= 4u) {
    while (((uintptr_t)p & 3u) != 0u) {
      *p++ = v;
      n--;
    }
    uint32_t w = (uint32_t)v;
    w |= w << 8;
    w |= w << 16;
    u32_alias_t *pw = (u32_alias_t *)p;
    while (n >= 16u) {
      pw[0] = w;
      pw[1] = w;
      pw[2] = w;
      pw[3] = w;
      pw += 4;
      n -= 16u;
    }
    while (n >= 4u) {
      *pw++ = w;
      n -= 4u;
    }
    p = (unsigned char *)pw;
  }
  while (n--) {
    *p++ = v;
  }
  return s;
}

int memcmp(const void *s1, const void *s2, size_t n) {
  const unsigned char *a = (const unsigned char *)s1;
  const unsigned char *b = (const unsigned char *)s2;
  if (n >= 4u && ((((uintptr_t)a ^ (uintptr_t)b) & 3u) == 0u)) {
    while (((uintptr_t)a & 3u) != 0u) {
      if (*a != *b) {
        return (int)*a - (int)*b;
      }
      a++;
      b++;
      n--;
    }
    const u32_alias_t *aw = (const u32_alias_t *)a;
    const u32_alias_t *bw = (const u32_alias_t *)b;
    while (n >= 4u && *aw == *bw) {
      aw++;
      bw++;
      n -= 4u;
    }
    a = (const unsigned char *)aw;
    b = (const unsigned char *)bw;
  }
  while (n--) {
    if (*a != *b) {
      return (int)*a - (int)*b;
    }
    a++;
    b++;
  }
  return 0;
}

size_t strlen(const char *s) {
  size_t len = 0;
  while (s[len] != '\0') {
    len++;
  }
  return len;
}

char *strcpy(char *dest, const char *src) {
  char *d = dest;
  while ((*d++ = *src++) != '\0') {
  }
  return dest;
}

char *strncpy(char *dest, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i] != '\0'; i++) {
    dest[i] = src[i];
  }
  for (; i < n; i++) {
    dest[i] = '\0';
  }
  return dest;
}

int strcmp(const char *s1, const char *s2) {
  const unsigned char *a = (const unsigned char *)s1;
  const unsigned char *b = (const unsigned char *)s2;
  while (*a && (*a == *b)) {
    a++;
    b++;
  }
  return (int)*a - (int)*b;
}

int strncmp(const char *s1, const char *s2, size_t n) {
  const unsigned char *a = (const unsigned char *)s1;
  const unsigned char *b = (const unsigned char *)s2;
  while (n--) {
    if (*a != *b || *a == '\0') {
      return (int)*a - (int)*b;
    }
    a++;
    b++;
  }
  return 0;
}

char *strchr(const char *s, int c) {
  char ch = (char)c;
  for (;; s++) {
    if (*s == ch) {
      return (char *)s;
    }
    if (*s == '\0') {
      return NULL;
    }
  }
}

int abs(int j) {
  return j < 0 ? -j : j;
}

long labs(long j) {
  return j < 0 ? -j : j;
}
