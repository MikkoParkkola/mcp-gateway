// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway: runs /usr/bin/security with the given arguments and this
// program's own stdin, stdout and stderr, as a gateway build would. With
// OWN_SESSION set it first moves to a security session without a screen.
#include <Security/AuthSession.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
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
    if (getenv("OWN_SESSION")) {
        SecuritySessionId id;
        SessionAttributeBits bits = 0;
        OSStatus made = SessionCreate(sessionKeepCurrentBootstrap, 0);
        OSStatus asked = SessionGetInfo(callerSecuritySession, &id, &bits);
        fprintf(stderr, "[session %d/%d screen %d] ", (int)made, (int)asked,
                (bits & sessionHasGraphicAccess) != 0);
    }
    argv[0] = "/usr/bin/security";
    if (posix_spawn(&child, argv[0], 0, 0, argv, environ)) return 125;
    if (waitpid(child, &status, 0) < 0) return 125;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 126;
}
