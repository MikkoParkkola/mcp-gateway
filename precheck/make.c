// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway measurement, never merged. Runs inside the preview's profile and
// makes one kind of tree that resists removal. Each step says whether it was
// made or refused. Usage: make CASE HOME OUTSIDE [N]
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void say(const char *step, int rc) {
    if (rc == 0) printf("  %s: made\n", step);
    else printf("  %s: REFUSED errno=%d (%s)\n", step, errno, strerror(errno));
}

static int put(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    static const char text[100] = "small file";
    ssize_t n = write(fd, text, sizeof text);
    close(fd);
    return n == (ssize_t)sizeof text ? 0 : -1;
}

// The group "everyone", by its fixed identifier: no name lookup, which the
// profile refuses.
static const unsigned char EVERYONE[16] = {0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD,
                                           0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x0C};

static int deny(const char *path, int everything) {
    static const acl_perm_t all[] = {ACL_READ_DATA, ACL_WRITE_DATA, ACL_EXECUTE, ACL_DELETE,
        ACL_APPEND_DATA, ACL_DELETE_CHILD, ACL_READ_ATTRIBUTES, ACL_WRITE_ATTRIBUTES,
        ACL_READ_EXTATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_READ_SECURITY, ACL_WRITE_SECURITY,
        ACL_CHANGE_OWNER};
    acl_t acl = acl_init(1);
    acl_entry_t entry;
    acl_permset_t perms;
    if (!acl || acl_create_entry(&acl, &entry) || acl_set_tag_type(entry, ACL_EXTENDED_DENY) ||
        acl_set_qualifier(entry, EVERYONE) || acl_get_permset(entry, &perms)) return -1;
    if (everything) {
        for (size_t i = 0; i < sizeof all / sizeof *all; i++)
            if (acl_add_perm(perms, all[i])) return -1;
    } else if (acl_add_perm(perms, ACL_DELETE) || acl_add_perm(perms, ACL_DELETE_CHILD)) {
        return -1;
    }
    if (acl_set_permset(entry, perms)) return -1;
    int rc = acl_set_file(path, ACL_TYPE_EXTENDED, acl);
    int kept = errno;
    acl_free(acl);
    errno = kept;
    return rc;
}

static int dir_with_child(const char *dir) {
    char child[256];
    snprintf(child, sizeof child, "%s/child", dir);
    return mkdir(dir, 0700) || put(child) ? -1 : 0;
}

static void flags(void) {
    put("file");
    say("file with uchg", chflags("file", UF_IMMUTABLE));
    put("append");
    say("file with uappnd", chflags("append", UF_APPEND));
    put("system");
    say("file with schg (root's flag)", chflags("system", SF_IMMUTABLE));
    symlink("nowhere", "link");
    say("symlink with uchg", lchflags("link", UF_IMMUTABLE));
    dir_with_child("dir");
    say("child with uchg", chflags("dir/child", UF_IMMUTABLE));
    say("folder with uchg", chflags("dir", UF_IMMUTABLE));
}

static void modes(void) {
    put("file");
    say("file with mode 000", chmod("file", 0));
    dir_with_child("dir");
    dir_with_child("dir/inner");
    say("inner folder with mode 000", chmod("dir/inner", 0));
    say("folder with mode 000", chmod("dir", 0));
}

static void acls(int everything) {
    put("file");
    say("file with a deny entry", deny("file", everything));
    dir_with_child("dir");
    say("child with a deny entry", deny("dir/child", everything));
    say("folder with a deny entry", deny("dir", everything));
}

static void combined(void) {
    dir_with_child("dir");
    say("child: deny all", deny("dir/child", 1));
    say("child: mode 000", chmod("dir/child", 0));
    say("child: uchg", chflags("dir/child", UF_IMMUTABLE));
    say("folder: mode 000", chmod("dir", 0));
    say("folder: deny all", deny("dir", 1));
    say("folder: uchg", chflags("dir", UF_IMMUTABLE));
}

static void deep(int levels) {
    int made = 0, why = 0;
    for (; made < levels; made++) {
        if (mkdir("level-twenty-letters", 0700) || chdir("level-twenty-letters")) {
            why = errno;
            break;
        }
    }
    int bottom = put("bottom");
    printf("  levels made: %d of %d (errno=%d), file at the bottom: %s\n", made, levels, why,
           bottom ? "REFUSED" : "made");
}

// Four processes, as each has its own 30 s of CPU.
static void big(int files) {
    for (int part = 0; part < 4; part++) {
        if (fork()) continue;
        int made = 0, share = files / 4;
        char name[64];
        for (int i = 0; i < share; i++) {
            if (i % 100 == 0) {
                snprintf(name, sizeof name, "d%d-%d", part, i / 100);
                mkdir(name, 0700);
            }
            snprintf(name, sizeof name, "d%d-%d/f%d", part, i / 100, i);
            made += put(name) == 0;
        }
        printf("  part %d: %d files made\n", part, made);
        fflush(stdout);
        _exit(0);
    }
    while (wait(NULL) > 0) {}
}

static void links(const char *outside) {
    char path[1024];
    snprintf(path, sizeof path, "%s/file", outside);
    say("symlink to a file outside", symlink(path, "to-file"));
    say("hard link to a file outside", link(path, "hard"));
    say("move a file in from outside", rename(path, "moved"));
    snprintf(path, sizeof path, "%s/folder", outside);
    say("symlink to a folder outside", symlink(path, "to-folder"));
    say("symlink to a folder outside, with uchg",
        symlink(path, "to-folder-locked") || lchflags("to-folder-locked", UF_IMMUTABLE) ? -1 : 0);
    put("one");
    say("hard link inside the home", link("one", "two"));
    say("that file with uchg", chflags("one", UF_IMMUTABLE));
}

// A process that left the group and the session, standing for one the scan
// did not find. It says its pid and lets the output go.
static int leave(void) {
    if (fork()) { wait(NULL); return 0; }
    setsid();
    if (fork()) _exit(0);
    printf("pid %d\n", getpid());
    fflush(stdout);
    int null = open("/dev/null", O_RDWR);
    for (int fd = 0; fd < 3; fd++) dup2(null, fd);
    return 1;
}

static void hold(void) {
    int fd = open("held", O_RDWR | O_CREAT, 0600);
    char block[4096] = {0};
    for (int i = 0; i < 600; i++) {
        if (write(fd, block, sizeof block) < 0) break;
        usleep(100000);
    }
}

static void keep_writing(const char *home) {
    time_t end = time(NULL) + 60;
    char name[1200];
    for (unsigned i = 0; time(NULL) < end; i++) {
        // By its own folder one time, by the home's full path the next.
        snprintf(name, sizeof name, "%s/w%u", i % 2 ? "." : home, i);
        int made = mkdir(name, 0700) == 0;
        size_t at = strlen(name);
        snprintf(name + at, sizeof name - at, "/f");
        made |= put(name) == 0;
        if (!made) {
            mkdir(home, 0700);
            usleep(1000);
        }
    }
}

// One name that is a folder at one moment and a link outside at the next.
static void keep_swapping(const char *outside) {
    time_t end = time(NULL) + 60;
    char folder[1024];
    snprintf(folder, sizeof folder, "%s/folder", outside);
    while (time(NULL) < end) {
        mkdir("s", 0700);
        put("s/file");
        rename("s", "t");
        symlink(folder, "s");
        unlink("s");
        if (rename("t", "s")) usleep(200);
    }
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *what = argv[1], *home = argv[2], *outside = argv[3];
    int n = argc > 4 ? atoi(argv[4]) : 0;
    if (chdir(home)) { perror("chdir"); return 3; }
    if (!strcmp(what, "flags")) flags();
    else if (!strcmp(what, "modes")) modes();
    else if (!strcmp(what, "acl-delete")) acls(0);
    else if (!strcmp(what, "acl-all")) acls(1);
    else if (!strcmp(what, "combined")) combined();
    else if (!strcmp(what, "deep")) deep(n);
    else if (!strcmp(what, "big")) big(n);
    else if (!strcmp(what, "links")) links(outside);
    else if (!strcmp(what, "held")) { if (leave()) hold(); }
    else if (!strcmp(what, "writer")) { if (leave()) keep_writing(home); }
    else if (!strcmp(what, "swapper")) { if (leave()) keep_swapping(outside); }
    else return 2;
    return 0;
}
