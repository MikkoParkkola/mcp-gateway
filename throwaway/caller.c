// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway: runs /usr/bin/security with the given arguments and this
// program's own stdin, stdout and stderr, as a gateway build would.
#include <spawn.h>
#include <sys/wait.h>
#ifndef BUILD
#define BUILD 1
#endif
extern char **environ;
volatile int build = BUILD; // makes each build a different program

int main(int argc, char **argv) {
    (void)argc;
    pid_t child;
    int status;
    argv[0] = "/usr/bin/security";
    if (posix_spawn(&child, argv[0], 0, 0, argv, environ)) return 125;
    if (waitpid(child, &status, 0) < 0) return 125;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}
