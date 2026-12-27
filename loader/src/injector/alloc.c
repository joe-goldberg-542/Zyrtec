/* INFO: Heap strings may still persist after freed. Those strings
           could be abused to detect ReZygisk. This code memsets those
           strings before it is freed, so it kills those detections.
           
         Those are called due to -Wl,--wrap=free -Wl,--wrap=realloc
           in Makefile/compilation, which makes the linker replace free()
           and realloc() with __wrap_free() and __wrap_realloc().
*/

#include <malloc.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "misc.h"

void __real_free(void *ptr);

__attribute__((used))
void __wrap_free(void *ptr) {
  if (!ptr) return;

  size_t usable = malloc_usable_size(ptr);
  if (usable > 0) secure_zero(ptr, usable);

  __real_free(ptr);
}

__attribute__((used))
void *__wrap_realloc(void *ptr, size_t new_size) {
  if (!ptr) return malloc(new_size);

  if (new_size == 0) {
    __wrap_free(ptr);

    return NULL;
  }

  size_t usable = malloc_usable_size(ptr);
  if (new_size <= usable) {
    if (new_size < usable)
      secure_zero((unsigned char *)ptr + new_size, usable - new_size);

    return ptr;
  }

  void *new_ptr = malloc(new_size);
  if (!new_ptr) return NULL;

  memcpy(new_ptr, ptr, usable);
  secure_zero(ptr, usable);
  __real_free(ptr);

  return new_ptr;
}

/* INFO: CSOLoader's linker_deinit() unconditionally calls pthread_getspecific,
           pthread_setspecific, and pthread_key_delete on g_tls_key even when
           g_tls_key_initialized is false (g_tls_key == 0), corrupting/deleting
           Bionic/ART TLS slot 0 and bumping its key sequence counter.
           Guard those calls via linker --wrap so slot 0 is never touched. */
int __real_pthread_key_create(pthread_key_t *key, void (*dtor)(void *));
int __real_pthread_key_delete(pthread_key_t key);
void *__real_pthread_getspecific(pthread_key_t key);
int __real_pthread_setspecific(pthread_key_t key, const void *value);

static bool g_rz_tls_key_active = false;
static pthread_key_t g_rz_tls_key = 0;

__attribute__((used))
int __wrap_pthread_key_create(pthread_key_t *key, void (*dtor)(void *)) {
  int ret = __real_pthread_key_create(key, dtor);
  if (ret == 0 && key) {
    g_rz_tls_key = *key;
    g_rz_tls_key_active = true;
  }

  return ret;
}

__attribute__((used))
int __wrap_pthread_key_delete(pthread_key_t key) {
  if (!g_rz_tls_key_active || key != g_rz_tls_key) return 0;

  g_rz_tls_key_active = false;
  g_rz_tls_key = 0;

  return __real_pthread_key_delete(key);
}

__attribute__((used))
void *__wrap_pthread_getspecific(pthread_key_t key) {
  if (!g_rz_tls_key_active || key != g_rz_tls_key) return NULL;

  return __real_pthread_getspecific(key);
}

__attribute__((used))
int __wrap_pthread_setspecific(pthread_key_t key, const void *value) {
  if (!g_rz_tls_key_active || key != g_rz_tls_key) return 0;

  return __real_pthread_setspecific(key, value);
}
