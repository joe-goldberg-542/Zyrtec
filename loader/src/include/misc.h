#ifndef MISC_H
#define MISC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

#ifdef __LP64__
  #define LP_SELECT(lp32, lp64) lp64
#else
  #define LP_SELECT(lp32, lp64) lp32
#endif

#define APP_ID(uid) uid % 100000

#define IS_ISOLATED_SERVICE(uid)      \
  ((APP_ID(uid)) >= 90000)

struct kernel_version {
  uint8_t major;
  unsigned int minor;
  unsigned int patch;
};

struct map_entry {
  uintptr_t start;
  uintptr_t end;
  int perms;
  bool is_private;
  uintptr_t offset;
  dev_t dev;
  ino_t inode;
  char *path;
};

struct maps_info {
  struct map_entry *maps;
  size_t length;
};

__attribute__((always_inline))
static inline void secure_zero(void *ptr, size_t len) {
  if (!ptr || len == 0) return;

  memset(ptr, 0, len);
  __asm__ volatile("" : : "r"(ptr) : "memory");
}

__attribute__((always_inline))
static inline void obf_decode(char *out, const uint8_t *enc, size_t len) {
  uint8_t key = 0x5A;
  __asm__ volatile("" : "+r"(key));

  for (size_t i = 0; i < len; i++) {
    out[i] = (char)(enc[i] ^ (uint8_t)(key + i * 13u));
  }
}

int parse_int(const char *str);

struct kernel_version parse_kversion();

struct maps_info *parse_maps(const char *pid);

void free_maps(struct maps_info *maps);

#endif /* MISC_H */
