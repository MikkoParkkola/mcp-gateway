// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// One call that brings the file `from` in as `to`, then what can be done
// through `to`. Throwaway measurement, never merged.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>

static void said(const char *what, int result) {
    int error = errno;
    printf("%s=%s ", what, result >= 0 ? "ok" : strerror(error));
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const char *op = argv[1], *from = argv[2], *to = argv[3];
    int direct = open(from, O_RDONLY);
    said("read-source", direct);
    int made = -1;
    if (!strcmp(op, "link")) made = link(from, to);
    else if (!strcmp(op, "linkat")) made = linkat(AT_FDCWD, from, AT_FDCWD, to, 0);
    else if (!strcmp(op, "clonefile")) made = clonefile(from, to, 0);
    else if (!strcmp(op, "rename")) made = rename(from, to);
    else return 2;
    said(op, made);
    if (made == 0) {
        char text[32] = {0};
        int in = open(to, O_RDONLY);
        said("read", in < 0 ? -1 : (int)read(in, text, sizeof text - 1));
        printf("content=%s ", !strncmp(text, "planted", 7) ? "planted" : "none");
        // The planted file is read-only for its owner too, as a CA file is.
        said("chmod", chmod(to, 0600));
        int out = open(to, O_WRONLY | O_APPEND);
        said("write", out < 0 ? -1 : (int)write(out, "+inside", 7));
    }
    printf("\n");
    return 0;
}
