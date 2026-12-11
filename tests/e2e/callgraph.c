// Ground truth for pt-perfetto: threads with an exactly known call tree that
// migrate between cpus mid-call. check.sql asserts the decoded slices match.
//   cc -O1 -g -fno-inline -fno-optimize-sibling-calls -pthread callgraph.c -o callgraph
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <unistd.h>

enum { THREADS = 4, ROUNDS = 50, DEPTH = 20 };

static volatile long sink;
static int ncpu;

__attribute__((noinline)) void leaf(int n) {
  for (int i = 0; i < 100; i++) sink += n * i;
}

// Calls leaf and itself DEPTH times: DEPTH+1 rec and leaf slices per round.
__attribute__((noinline)) void rec(int d) {
  leaf(d);
  if (d > 0) rec(d - 1);
  sink++;  // keeps the recursive call from being a tail call
}

// Moves to another cpu while `round_` is on the stack. Each thread bounces
// between its own two cpus, so a cpu often sees the same thread again with
// nothing in between: the decoder must still order the pieces by time.
__attribute__((noinline)) void migrate(int cpu) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu % ncpu, &set);
  sched_setaffinity(0, sizeof set, &set);
}

__attribute__((noinline)) void round_(int t, int r) {
  (void)r;
  migrate(2 * t);
  rec(DEPTH);
  migrate(2 * t + 1);
  rec(DEPTH);
}

__attribute__((noinline)) void *thread_main(void *arg) {
  int t = (int)(long)arg;
  for (int r = 0; r < ROUNDS; r++) round_(t, r);
  return NULL;
}

int main(void) {
  ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  pthread_t th[THREADS];
  for (long t = 0; t < THREADS; t++) pthread_create(&th[t], NULL, thread_main, (void *)t);
  for (int t = 0; t < THREADS; t++) pthread_join(th[t], NULL);
  printf("%ld\n", sink);
  return 0;
}
