// Ground truth for control flow that breaks call/return pairing: tail calls,
// PLT stubs, libc calling back, longjmp, C++ exceptions, a signal handler, a
// ucontext coroutine. Each test_* runs one case ROUNDS times under main;
// check-gotchas.sql asserts the decoded tree.
//   c++ -O2 -g gotchas.cc -o gotchas
#include <csetjmp>
#include <csignal>
#include <cstdlib>
#include <cstdio>
#include <stdexcept>
#include <sys/time.h>
#include <ucontext.h>

#define NOINLINE __attribute__((noinline))
enum { ROUNDS = 20 };
static volatile long sink;

NOINLINE void work() { for (int i = 0; i < 200; i++) sink += i; }

// Tail call: tail_from jumps to tail_to, which returns to test_tail.
NOINLINE void tail_to(int x) { work(); sink += x; }
NOINLINE void tail_from(int x) { sink++; tail_to(x + 1); }
NOINLINE void test_tail() { tail_from(1); work(); }

// libc calling back into the program, through the PLT.
NOINLINE int cmp_ints(const void *a, const void *b) { work(); return *(const int *)a - *(const int *)b; }
NOINLINE void test_qsort() { int v[8] = {5, 3, 7, 1, 8, 2, 6, 4}; qsort(v, 8, sizeof v[0], cmp_ints); }

// longjmp out of two frames (glibc's __longjmp ends in an indirect jmp).
static jmp_buf env;
NOINLINE void lj_deep2() { work(); longjmp(env, 1); }
NOINLINE void lj_deep1() { lj_deep2(); sink++; }
NOINLINE void test_longjmp() { if (!setjmp(env)) lj_deep1(); work(); }

// C++ exception through two frames.
NOINLINE void ex_deep2() { work(); throw std::runtime_error("x"); }
NOINLINE void ex_deep1() { ex_deep2(); sink++; }
NOINLINE void test_exception() { try { ex_deep1(); } catch (const std::exception &) { work(); } }

// A signal handler interrupting a busy loop.
static volatile sig_atomic_t fired;
NOINLINE void on_alarm(int) { work(); fired = 1; }
NOINLINE void spin() { while (!fired) sink++; }
NOINLINE void test_signal() {
  fired = 0;
  itimerval t = {{0, 0}, {0, 2000}};
  setitimer(ITIMER_REAL, &t, nullptr);
  spin();
  work();
}

// A coroutine: test_coroutine and co_body switch back and forth.
static ucontext_t main_ctx, co_ctx;
static char co_stack[64 << 10];
NOINLINE void co_body() { for (;;) { work(); swapcontext(&co_ctx, &main_ctx); } }
NOINLINE void test_coroutine() {
  getcontext(&co_ctx);
  co_ctx.uc_stack = {co_stack, 0, sizeof co_stack};
  makecontext(&co_ctx, co_body, 0);
  for (int i = 0; i < 3; i++) { swapcontext(&main_ctx, &co_ctx); work(); }
}

int main() {
  signal(SIGALRM, on_alarm);
  for (int r = 0; r < ROUNDS; r++) {
    test_tail();
    test_qsort();
    test_longjmp();
    test_exception();
    test_signal();
    test_coroutine();
  }
  printf("%ld\n", sink);
}
