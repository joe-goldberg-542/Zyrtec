#include "daemon.h"
#include "logging.h"
#include "misc.h"

#include <sys/stat.h>

#include "hook.h"
#include "ptrace_clear.h"

__attribute__((visibility("default")))
void entry(void *addr, size_t size, int tango_flag, int clear_ptrace_msg) {
  LOGD("ReZygisk%s library injected, version %s", tango_flag ? " [TANGO]" : "", ZKSU_VERSION);

  start_addr = addr;
  block_size = size;

  static const uint8_t enc_self_lib[] =
#ifdef __LP64__
    { 0x75, 0x03, 0x15, 0xf5, 0xef, 0xb4, 0xc9, 0xd1, 0xa0, 0xe0, 0xb1, 0x86, 0x92, 0x76, 0x7c, 0x78, 0x59, 0x18, 0x36, 0x34, 0x24, 0x12, 0x1f, 0xec, 0xe1, 0xf4, 0x83, 0xd5, 0xaf, 0xb1, 0xd6, 0xd9, 0xd5, 0x6b, 0x7d, 0x43, 0x54, 0x42, 0x2f, 0x3c, 0x11, 0x04, 0x52, 0xfa, 0xf9, 0xa3 };
#else
    { 0x75, 0x03, 0x15, 0xf5, 0xef, 0xb4, 0xc9, 0xd1, 0xa0, 0xe0, 0xb1, 0x86, 0x92, 0x76, 0x7c, 0x78, 0x59, 0x18, 0x36, 0x34, 0x24, 0x12, 0x1f, 0xec, 0xe1, 0xf4, 0x83, 0xd5, 0xaf, 0xb1, 0xcf, 0x81, 0x93, 0x65, 0x6e, 0x58, 0x49, 0x52, 0x3b, 0x3e, 0x4c, 0x1c, 0x13, 0x89 };
#endif
  char self_path[sizeof(enc_self_lib)];
  obf_decode(self_path, enc_self_lib, sizeof(enc_self_lib));

  struct stat self_stat;
  int stat_ret = stat(self_path, &self_stat);
  secure_zero(self_path, sizeof(self_path));
  if (stat_ret != 0) {
    PLOGE("Failed to stat self library");
    secure_zero(&self_stat, sizeof(self_stat));

    return;
  }

  self_dev = self_stat.st_dev;
  self_ino = self_stat.st_ino;
  secure_zero(&self_stat, sizeof(self_stat));

  LOGD("start plt hooking");
  hook_functions();

  if (clear_ptrace_msg) {
    LOGD("Stale ptrace_message detected, sending seccomp event");

    perform_ptrace_message_clear();
  }

  if (!rezygiskd_zygote_injected()) {
    LOGE("ReZygiskd is not running");

    return;
  }

  LOGD("Zygisk library execution done, addr: %p, size: %zu", addr, size);
}
