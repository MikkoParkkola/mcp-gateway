// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Throwaway measurement: the same keychain calls the gateway makes, prompts off.
// probe KEYCHAIN ACTION NAME ; prints one line per action, never prompts.
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

#ifndef BUILD
#define BUILD 1
#endif
static const char *ACCOUNT = "mcp-gateway";
static const char *VALUE = "measured-value";
volatile int build = BUILD; // makes each build a different program

static CFStringRef str(const char *s) {
    return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

static CFMutableDictionaryRef dict(const char *name) {
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(d, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(d, kSecAttrService, str(name));
    CFDictionarySetValue(d, kSecAttrAccount, str(ACCOUNT));
    return d;
}

static CFMutableDictionaryRef query(SecKeychainRef kc, const char *name) {
    CFMutableDictionaryRef q = dict(name);
    if (kc) {
        const void *list[] = {kc};
        CFDictionarySetValue(q, kSecMatchSearchList,
                             CFArrayCreate(NULL, list, 1, &kCFTypeArrayCallBacks));
    }
    return q;
}

// Attributes only: asks for no secret data.
static OSStatus exists(SecKeychainRef kc, const char *name) {
    CFMutableDictionaryRef q = query(kc, name);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
    CFTypeRef found = NULL;
    OSStatus s = SecItemCopyMatching(q, &found);
    if (!s) printf("%s; ", found ? "found" : "NOTHING RETURNED");
    return s;
}

static CFDataRef data(const char *s) {
    return CFDataCreate(NULL, (const UInt8 *)s, (CFIndex)strlen(s));
}

// Decrypt open to any application: a NULL application list, no prompt.
static OSStatus any_application(CFStringRef label, SecAccessRef *access, int open_owner) {
    OSStatus s = SecAccessCreate(label, NULL, access);
    if (s) return s;
    CFArrayRef acls = SecAccessCopyMatchingACLList(*access, kSecACLAuthorizationDecrypt);
    if (!acls) return errSecInvalidACL;
    if (open_owner) { // also let any application change the rules
        CFArrayRef owner = SecAccessCopyMatchingACLList(*access, kSecACLAuthorizationChangeACL);
        if (!owner) return errSecInvalidACL;
        s = SecACLSetContents((SecACLRef)CFArrayGetValueAtIndex(owner, 0), NULL, label, 0);
        if (s) return s;
    }
    for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
        s = SecACLSetContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), NULL, label, 0);
        if (s) return s;
    }
    return errSecSuccess;
}

static OSStatus add(SecKeychainRef kc, const char *name, int any) {
    CFMutableDictionaryRef a = dict(name);
    CFDictionarySetValue(a, kSecAttrLabel, str(name));
    CFDictionarySetValue(a, kSecValueData, data(VALUE));
    if (kc) CFDictionarySetValue(a, kSecUseKeychain, kc);
    if (any) {
        SecAccessRef access = NULL;
        OSStatus s = any_application(str(name), &access, any == 2);
        if (s) { printf("access list status %d; ", (int)s); return s; }
        CFDictionarySetValue(a, kSecAttrAccess, access);
    }
    return SecItemAdd(a, NULL);
}

static OSStatus find(SecKeychainRef kc, const char *name, SecKeychainItemRef *item, int with_data) {
    UInt32 n = 0; void *p = NULL;
    OSStatus s = SecKeychainFindGenericPassword(kc, (UInt32)strlen(name), name,
        (UInt32)strlen(ACCOUNT), ACCOUNT, with_data ? &n : NULL, with_data ? &p : NULL, item);
    if (!s && with_data) {
        printf("%s; ", n == strlen(VALUE) && !memcmp(p, VALUE, n) ? "value matches" : "VALUE DIFFERS");
        SecKeychainItemFreeContent(NULL, p);
    }
    return s;
}

static OSStatus show_access(SecKeychainRef kc, const char *name) {
    SecKeychainItemRef item = NULL; SecAccessRef access = NULL; CFArrayRef acls = NULL;
    OSStatus s = find(kc, name, &item, 0);
    if (!s) s = SecKeychainItemCopyAccess(item, &access);
    if (!s) s = SecAccessCopyACLList(access, &acls);
    if (s) return s;
    for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
        SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
        CFArrayRef apps = NULL; CFStringRef about = NULL; SecKeychainPromptSelector sel = 0;
        OSStatus t = SecACLCopyContents(acl, &apps, &about, &sel);
        CFStringRef line = CFStringCreateWithFormat(NULL, NULL,
            CFSTR("  rule %ld: status %d, applications %@, prompt %d, for %@, text %@"), (long)i, (int)t,
            apps ? (CFTypeRef)CFStringCreateWithFormat(NULL, NULL, CFSTR("%ld"), (long)CFArrayGetCount(apps))
                 : (CFTypeRef)CFSTR("ANY"),
            (int)sel, SecACLCopyAuthorizations(acl), about ? about : CFSTR("-"));
        static char out[16384];
        CFStringGetCString(line, out, sizeof out, kCFStringEncodingUTF8);
        for (char *c = out; *c; c++) if (*c == '\n') *c = ' ';
        puts(out);
    }
    return s;
}

int main(int argc, char **argv) {
    if (argc != 4) return 64;
    const char *what = argv[2], *name = argv[3];
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainSetUserInteractionAllowed(false);
    // "-" is the default keychain, as the gateway uses it.
    if (!s && strcmp(argv[1], "-")) s = SecKeychainOpen(argv[1], &kc);
    if (s) { printf("SETUP FAILED %d\n", (int)s); return 65; }
    if (!strcmp(what, "write")) s = add(kc, name, 0);
    else if (!strcmp(what, "write-any")) s = add(kc, name, 1);
    else if (!strcmp(what, "write-open")) s = add(kc, name, 2);
    else if (!strcmp(what, "read")) s = find(kc, name, NULL, 1);
    else if (!strcmp(what, "exists")) s = exists(kc, name);
    else if (!strcmp(what, "comment")) {
        CFMutableDictionaryRef q = query(kc, name);
        CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
        CFDictionaryRef found = NULL;
        s = SecItemCopyMatching(q, (CFTypeRef *)&found);
        CFStringRef text = s ? NULL : CFDictionaryGetValue(found, kSecAttrComment);
        char out[256] = "none";
        if (text) CFStringGetCString(text, out, sizeof out, kCFStringEncodingUTF8);
        printf("comment %s; ", out);
    } else if (!strcmp(what, "status")) {
        SecKeychainStatus bits = 0;
        s = SecKeychainGetStatus(kc, &bits);
        printf("unlocked %d; ", (bits & kSecUnlockStateStatus) != 0);
    }
    // The library's safe `SecKeychain::unlock(None)`: no password, prompts off.
    else if (!strcmp(what, "unlock")) {
        if (!kc) s = SecKeychainCopyDefault(&kc);
        if (!s) s = SecKeychainUnlock(kc, 0, NULL, false);
    }
    else if (!strcmp(what, "access")) s = show_access(kc, name);
    else if (!strcmp(what, "delete")) s = SecItemDelete(query(kc, name));
    else if (!strcmp(what, "update")) {
        CFMutableDictionaryRef v = CFDictionaryCreateMutable(
            NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(v, kSecValueData, data(VALUE));
        s = SecItemUpdate(query(kc, name), v);
    } else return 64;
    printf("build %d, %s %s: status %d\n", build, what, name, (int)s);
    return 0;
}
