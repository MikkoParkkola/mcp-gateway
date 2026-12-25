// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway measurement, never merged. Adds up what a folder tree takes on
// disk, TIMES times, one start a second, following no link. "hidden" counts
// what it could not look into: that part of the tree is not in the sum.
// Usage: measure PATH TIMES
#include <errno.h>
#include <fts.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double wall(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static double cpu(void) {
    struct rusage use;
    getrusage(RUSAGE_SELF, &use);
    return (double)(use.ru_utime.tv_sec + use.ru_stime.tv_sec) +
           (double)(use.ru_utime.tv_usec + use.ru_stime.tv_usec) / 1e6;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    for (int i = 0; i < atoi(argv[2]); i++) {
        double began = wall(), burnt = cpu();
        long long bytes = 0;
        long entries = 0, hidden = 0;
        char *paths[] = {argv[1], NULL};
        FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
        if (!tree) { perror("fts_open"); return 3; }
        for (FTSENT *e; (e = fts_read(tree));) {
            if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) hidden++;
            else if (e->fts_info != FTS_DP) {
                entries++;
                bytes += (long long)e->fts_statp->st_blocks * 512;
            }
        }
        fts_close(tree);
        double took = wall() - began;
        printf("    sum %d: %.3f s, cpu %.3f s, %ld entries, %lld MiB, hidden %ld\n", i + 1, took,
               cpu() - burnt, entries, bytes >> 20, hidden);
        fflush(stdout);
        if (took < 1 && i + 1 < atoi(argv[2])) usleep((useconds_t)((1 - took) * 1e6));
    }
    return 0;
}
