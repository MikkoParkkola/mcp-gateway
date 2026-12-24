// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/acl.h>
#include <uuid/uuid.h>

/* argv[1]: the path; argv[2]: the qualifier UUID, already in hand (no
   name or directory lookup). Prints "set" or "errno=<n>". */
int main(int argc, char **argv) {
    uuid_t id;
    acl_t acl;
    acl_entry_t entry;
    acl_permset_t perms;
    if (argc != 3 || uuid_parse(argv[2], id) != 0) {
        fprintf(stderr, "usage: acl_fixture <path> <uuid>\n");
        return 2;
    }
    acl = acl_init(1);
    if (acl == NULL || acl_create_entry(&acl, &entry) != 0 ||
        acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) != 0 ||
        acl_set_qualifier(entry, id) != 0 || acl_get_permset(entry, &perms) != 0 ||
        acl_add_perm(perms, ACL_WRITE_DATA) != 0 || acl_set_permset(entry, perms) != 0) {
        fprintf(stderr, "building the ACL: %s\n", strerror(errno));
        return 2;
    }
    if (acl_set_file(argv[1], ACL_TYPE_EXTENDED, acl) != 0) {
        printf("errno=%d\n", errno);
        return 1;
    }
    printf("set\n");
    return 0;
}
