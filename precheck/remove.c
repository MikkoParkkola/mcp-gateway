// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway measurement, never merged. Removes a folder tree as the gateway
// would: every step relative to an open folder, no link followed. A nested
// folder is first moved up into the tree's top, so no depth needs more than
// two open folders. An entry is unlocked only when its removal is refused,
// and never when it has a second name, which may lie outside.
// Usage: remove PARENT NAME SECONDS [trust-links]
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static long files, folders, moved, unlocked, second_names, complaints, passes;
static double deadline;
// Unlock a file with a second name too (only right where the sandbox refuses
// every hard link to a file outside).
static int trust_links;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void complain(const char *step, const char *name) {
    if (complaints++ < 12)
        printf("    refused: %s %.60s errno=%d (%s)\n", step, name, errno, strerror(errno));
}

// The flags first (they block every other change), then the access list,
// then the mode; each by name under the open folder, never through a link.
static void unlock(int at, const char *name) {
    struct stat st;
    // An access list may refuse even the look: then only the list is cleared
    // first, and the look is asked again.
    int seen = !fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW);
    if (!seen && errno == ENOENT) return;
    if (seen && !S_ISDIR(st.st_mode) && st.st_nlink > 1 && !trust_links) {
        second_names++;
        return;
    }
    unlocked++;
    struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FLAGS};
    u_int32_t plain = seen ? st.st_flags & ~(u_int32_t)(UF_IMMUTABLE | UF_APPEND) : 0;
    if ((!seen || plain != st.st_flags) &&
        setattrlistat(at, name, &list, &plain, sizeof plain, FSOPT_NOFOLLOW))
        complain("clearing flags", name);
    // An access list that says "none": the kernel's own record, by hand.
    struct {
        attrreference_t where;
        u_int32_t magic;
        unsigned char owner[16], group[16];
        u_int32_t entries, acl_flags;
    } none = {{sizeof(attrreference_t), 44}, 0x012cc16d, {0}, {0}, (u_int32_t)-1, 0};
    list.commonattr = ATTR_CMN_EXTENDED_SECURITY;
    if (setattrlistat(at, name, &list, &none, sizeof none, FSOPT_NOFOLLOW))
        complain("clearing the access list", name);
    if (!seen && fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW)) {
        complain("looking at", name);
        return;
    }
    if (!S_ISLNK(st.st_mode) && fchmodat(at, name, 0700, AT_SYMLINK_NOFOLLOW))
        complain("setting the mode", name);
}

static int drop(int at, const char *name, int flag) {
    if (!unlinkat(at, name, flag)) return 0;
    if (errno == ENOENT) return 0;
    if (errno == ENOTEMPTY) return -1;
    unlock(at, name);
    if (!unlinkat(at, name, flag) || errno == ENOENT) return 0;
    complain(flag ? "removing folder" : "removing", name);
    return -1;
}

static int open_folder(int at, const char *name) {
    return openat(at, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static DIR *listing(int folder) {
    int again = openat(folder, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return again < 0 ? NULL : fdopendir(again);
}

static int dots(const char *name) { return !strcmp(name, ".") || !strcmp(name, ".."); }

static int is_folder(int at, const char *name) {
    struct stat st;
    return !fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode);
}

// Empty one folder of the top: its files go, its folders move up.
static void empty(int top, const char *name) {
    int folder = open_folder(top, name);
    if (folder < 0) {
        unlock(top, name);
        folder = open_folder(top, name);
    }
    if (folder < 0) {
        if (errno != ENOENT) complain("opening", name);
        return;
    }
    DIR *entries = listing(folder);
    struct dirent *entry;
    while (entries && (entry = readdir(entries)) && now() < deadline) {
        if (dots(entry->d_name)) continue;
        if (is_folder(folder, entry->d_name)) {
            char up[64];
            snprintf(up, sizeof up, ".up-%ld", moved++);
            if (renameat(folder, entry->d_name, top, up)) {
                unlock(top, name);
                unlock(folder, entry->d_name);
                if (renameat(folder, entry->d_name, top, up) && errno != ENOENT)
                    complain("moving up", entry->d_name);
            }
        } else if (!unlinkat(folder, entry->d_name, 0)) {
            files++;
        } else {
            unlock(top, name);
            if (!drop(folder, entry->d_name, 0)) files++;
        }
    }
    if (entries) closedir(entries);
    close(folder);
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    trust_links = argc > 4;
    double began = now();
    deadline = began + atof(argv[3]);
    int parent = open_folder(AT_FDCWD, argv[1]);
    int top = parent < 0 ? -1 : open_folder(parent, argv[2]);
    if (top < 0) { perror("opening the tree"); return 3; }
    int left = 1;
    long refused_before = -1;
    while (now() < deadline) {
        passes++;
        left = 0;
        long done = files + folders + moved;
        DIR *entries = listing(top);
        struct dirent *entry;
        while (entries && (entry = readdir(entries)) && now() < deadline) {
            if (dots(entry->d_name)) continue;
            left++;
            if (is_folder(top, entry->d_name)) {
                empty(top, entry->d_name);
                if (!drop(top, entry->d_name, AT_REMOVEDIR)) folders++;
            } else if (!drop(top, entry->d_name, 0)) {
                files++;
            }
        }
        if (entries) closedir(entries);
        if (!left) break;
        // Nothing moved in a whole pass: it will not in the next one.
        if (files + folders + moved == done && refused_before == done) break;
        refused_before = done;
    }
    int gone = !unlinkat(parent, argv[2], AT_REMOVEDIR);
    int why = gone ? 0 : errno;
    printf("    result: %s in %.3f s (files %ld, folders %ld, moved up %ld, unlocked %ld, "
           "second names left locked %ld, refusals %ld, passes %ld, last errno %d)\n",
           gone ? "REMOVED" : "NOT REMOVED", now() - began, files, folders, moved, unlocked,
           second_names, complaints, passes, why);
    return gone ? 0 : 1;
}
