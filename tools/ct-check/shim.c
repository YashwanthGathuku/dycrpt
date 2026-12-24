/* Memcheck client requests. Outside Valgrind they do nothing.
   memcheck.h is under a BSD-style licence, unlike the rest of Valgrind. */
#include <stddef.h>
#include <valgrind/memcheck.h>

void ct_secret(void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
void ct_public(const void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }
