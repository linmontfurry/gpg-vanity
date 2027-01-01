#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN 1
#include "output.h"
#include "fingerprint.h"
#include "platform.h"
#include "vanity.h"

#include <aclapi.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define strtok_r strtok_s

static int quote_arg(char *dst, size_t cap, size_t used, const char *arg) {
    size_t backslashes = 0;
    if (used && used + 1 < cap) dst[used++] = ' ';
    if (used + 1 >= cap) return -1;
    dst[used++] = '"';
    for (const char *p = arg; *p; ++p) {
        if (*p == '\\') {
            backslashes++;
            continue;
        }
        if (*p == '"') {
            if (used + backslashes * 2 + 2 >= cap) return -1;
            for (size_t i = 0; i < backslashes * 2; ++i) dst[used++] = '\\';
            dst[used++] = '\\';
            dst[used++] = '"';
            backslashes = 0;
            continue;
        }
        if (used + backslashes + 1 >= cap) return -1;
        for (size_t i = 0; i < backslashes; ++i) dst[used++] = '\\';
        dst[used++] = *p;
        backslashes = 0;
    }
    if (used + backslashes * 2 + 2 >= cap) return -1;
    for (size_t i = 0; i < backslashes * 2; ++i) dst[used++] = '\\';
    dst[used++] = '"';
    dst[used] = 0;
    return (int)used;
}

static int run_gpg(const char *home, const char *const *extra, const void *input, size_t input_len,
                   char *output, size_t cap) {
    if (!cap || gv_interrupted) return -1;
    char gpg[MAX_PATH];
    if (!SearchPathA(NULL, "gpg.exe", NULL, sizeof(gpg), gpg, NULL) &&
        !SearchPathA(NULL, "gpg", NULL, sizeof(gpg), gpg, NULL))
        return -1;
    char cmdline[8192];
    size_t used = 0;
    cmdline[0] = 0;
    const char *fixed[] = {gpg, "--no-options", "--homedir", home, "--batch", "--no-tty",
                           "--no-autostart", "--no-auto-check-trustdb", "--no-auto-key-retrieve",
                           "--no-auto-key-import", "--auto-key-locate", "clear", NULL};
    for (size_t i = 0; fixed[i]; ++i) {
        int next = quote_arg(cmdline, sizeof(cmdline), used, fixed[i]);
        if (next < 0) return -1;
        used = (size_t)next;
    }
    for (size_t i = 0; extra && extra[i]; ++i) {
        int next = quote_arg(cmdline, sizeof(cmdline), used, extra[i]);
        if (next < 0) return -1;
        used = (size_t)next;
    }

    SECURITY_ATTRIBUTES inherit = {sizeof(inherit), NULL, TRUE};
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, nul = NULL;
    HANDLE passed[3] = {0};
    STARTUPINFOEXA start;
    PROCESS_INFORMATION proc;
    size_t sent = 0, got_n = 0;
    int bad = 0;
    double deadline = 0;
    DWORD code = 1;
    ZeroMemory(&start, sizeof(start));
    ZeroMemory(&proc, sizeof(proc));
    if (!CreatePipe(&in_r, &in_w, &inherit, 0) || !CreatePipe(&out_r, &out_w, &inherit, 0)) goto failed;
    nul = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, 0, NULL);
    if (nul == INVALID_HANDLE_VALUE) goto failed;
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    start.StartupInfo.cb = sizeof(start);
    start.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    start.StartupInfo.wShowWindow = SW_HIDE;
    start.StartupInfo.hStdInput = in_r;
    start.StartupInfo.hStdOutput = out_w;
    start.StartupInfo.hStdError = nul;
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    start.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, attr_size);
    if (!start.lpAttributeList) goto failed;
    if (!InitializeProcThreadAttributeList(start.lpAttributeList, 1, 0, &attr_size)) {
        HeapFree(GetProcessHeap(), 0, start.lpAttributeList);
        start.lpAttributeList = NULL;
        goto failed;
    }
    passed[0] = in_r;
    passed[1] = out_w;
    passed[2] = nul;
    if (!UpdateProcThreadAttribute(start.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, passed,
                                   sizeof(passed), NULL, NULL))
        goto failed;

    if (!CreateProcessA(gpg, cmdline, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, NULL,
                        NULL, &start.StartupInfo, &proc))
        goto failed;
    CloseHandle(in_r);
    in_r = NULL;
    CloseHandle(out_w);
    out_w = NULL;
    CloseHandle(nul);
    nul = NULL;

    deadline = platform_monotonic() + 60.0;
    if (!input) input_len = 0;
    if (!input_len) {
        CloseHandle(in_w);
        in_w = NULL;
    }
    for (;;) {
        if (gv_interrupted || platform_monotonic() > deadline) {
            bad = 1;
            break;
        }
        if (in_w && sent < input_len) {
            DWORD chunk = (DWORD)(input_len - sent > 65536 ? 65536 : input_len - sent);
            DWORD wrote = 0;
            if (!WriteFile(in_w, (const unsigned char *)input + sent, chunk, &wrote, NULL)) {
                bad = GetLastError() != ERROR_BROKEN_PIPE;
                break;
            }
            sent += wrote;
            if (sent == input_len) {
                CloseHandle(in_w);
                in_w = NULL;
            }
        }
        DWORD avail = 0;
        if (!PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) break;
            bad = 1;
            break;
        }
        if (avail) {
            char buf[4096];
            DWORD got = 0;
            if (!ReadFile(out_r, buf, sizeof(buf), &got, NULL)) {
                if (GetLastError() == ERROR_BROKEN_PIPE) break;
                bad = 1;
                break;
            }
            if (!got) break;
            if (got_n + got >= cap) {
                bad = 1;
                break;
            }
            memcpy(output + got_n, buf, got);
            got_n += got;
            continue;
        }
        if (WaitForSingleObject(proc.hProcess, 25) == WAIT_OBJECT_0) {
            for (;;) {
                DWORD left = 0;
                if (!PeekNamedPipe(out_r, NULL, 0, NULL, &left, NULL) || !left) break;
                char buf[4096];
                DWORD got = 0;
                if (!ReadFile(out_r, buf, sizeof(buf), &got, NULL) || !got) break;
                if (got_n + got >= cap) {
                    bad = 1;
                    break;
                }
                memcpy(output + got_n, buf, got);
                got_n += got;
            }
            break;
        }
    }
    if (in_w) CloseHandle(in_w);
    CloseHandle(out_r);
    output[got_n] = 0;
    if (bad || gv_interrupted) TerminateProcess(proc.hProcess, 1);
    WaitForSingleObject(proc.hProcess, 60000);
    GetExitCodeProcess(proc.hProcess, &code);
    CloseHandle(proc.hProcess);
    CloseHandle(proc.hThread);
    if (start.lpAttributeList) {
        DeleteProcThreadAttributeList(start.lpAttributeList);
        HeapFree(GetProcessHeap(), 0, start.lpAttributeList);
    }
    return !bad && !gv_interrupted && sent == input_len && code == 0 ? 0 : -1;
failed:
    if (in_r) CloseHandle(in_r);
    if (in_w) CloseHandle(in_w);
    if (out_r) CloseHandle(out_r);
    if (out_w) CloseHandle(out_w);
    if (nul && nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (start.lpAttributeList) {
        DeleteProcThreadAttributeList(start.lpAttributeList);
        HeapFree(GetProcessHeap(), 0, start.lpAttributeList);
    }
    return -1;
}

static int write_new_file(const char *path, const void *data, size_t n, int private_acl) {
    HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(file);
        DeleteFileA(path);
        return -1;
    }
    const unsigned char *p = data;
    while (n) {
        DWORD chunk = n > 1048576 ? 1048576 : (DWORD)n;
        DWORD wrote = 0;
        if (!WriteFile(file, p, chunk, &wrote, NULL) || wrote != chunk) {
            CloseHandle(file);
            return -1;
        }
        p += wrote;
        n -= wrote;
    }
    if (!FlushFileBuffers(file)) {
        CloseHandle(file);
        return -1;
    }
    CloseHandle(file);
    if (!private_acl) return 0;
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return -1;
    DWORD need = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &need);
    TOKEN_USER *user = malloc(need);
    if (!user || !GetTokenInformation(token, TokenUser, user, need, &need)) {
        free(user);
        CloseHandle(token);
        return -1;
    }
    EXPLICIT_ACCESS_A access;
    ZeroMemory(&access, sizeof(access));
    access.grfAccessPermissions = GENERIC_ALL;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (LPSTR)user->User.Sid;
    PACL acl = NULL;
    DWORD rc = SetEntriesInAclA(1, &access, NULL, &acl);
    if (rc == ERROR_SUCCESS)
        rc = SetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl,
                                   NULL);
    if (acl) LocalFree(acl);
    free(user);
    CloseHandle(token);
    return rc == ERROR_SUCCESS ? 0 : -1;
}

static void remove_tree(const char *dir) {
    char pattern[MAX_PATH];
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    WIN32_FIND_DATAA found;
    HANDLE search = FindFirstFileA(pattern, &found);
    if (search != INVALID_HANDLE_VALUE) {
        do {
            if (!strcmp(found.cFileName, ".") || !strcmp(found.cFileName, "..")) continue;
            char child[MAX_PATH];
            snprintf(child, sizeof(child), "%s\\%s", dir, found.cFileName);
            if (found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) remove_tree(child);
            else DeleteFileA(child);
        } while (FindNextFileA(search, &found));
        FindClose(search);
    }
    RemoveDirectoryA(dir);
}

static int make_verify_dir(char *path, size_t cap) {
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    if (!n || n >= sizeof(tmp)) return -1;
    for (unsigned i = 0; i < 100; ++i) {
        unsigned token = GetTickCount() ^ (GetCurrentProcessId() * 17u) ^ (i * 0x9E3779B9u);
        if (snprintf(path, cap, "%sgpg-vanity-verify-%08x", tmp, token) < 0) return -1;
        if (CreateDirectoryA(path, NULL)) return 0;
        if (GetLastError() != ERROR_ALREADY_EXISTS) return -1;
    }
    return -1;
}

static size_t fields(char *line, char **out, size_t cap) {
    size_t n = 0;
    if (cap) out[n++] = line;
    for (char *p = line; *p; p++)
        if (*p == ':') {
            *p = 0;
            if (n < cap) out[n++] = p + 1;
        }
    return n;
}

typedef struct {
    unsigned uids, subs, certs, bindings;
} key_shape;

static int public_shape(const pgp_buffer *key, key_shape *shape) {
    size_t at = 0;
    unsigned primaries = 0;
    memset(shape, 0, sizeof(*shape));
    while (at < key->len) {
        if (key->len - at < 2 || (key->data[at] & 0xc0) != 0xc0) return -1;
        unsigned tag = key->data[at++] & 63;
        size_t n = key->data[at++];
        if (n >= 192 && n < 224) {
            if (at == key->len) return -1;
            n = ((n - 192) << 8) + key->data[at++] + 192;
        } else if (n == 255) {
            if (key->len - at < 4) return -1;
            n = (size_t)key->data[at] << 24 | (size_t)key->data[at + 1] << 16 | (size_t)key->data[at + 2] << 8 |
                key->data[at + 3];
            at += 4;
        } else if (n >= 224)
            return -1;
        if (n > key->len - at) return -1;
        if (tag == 6) {
            if (primaries++ || at != 2) return -1;
        } else if (!primaries)
            return -1;
        else if (tag == 13)
            shape->uids++;
        else if (tag == 14)
            shape->subs++;
        else if (tag == 2) {
            if (n < 2 || key->data[at] != 4) return -1;
            if (key->data[at + 1] == 0x13)
                shape->certs++;
            else if (key->data[at + 1] == 0x18)
                shape->bindings++;
            else
                return -1;
        } else
            return -1;
        at += n;
    }
    return primaries == 1 && shape->uids && shape->certs == shape->uids && shape->bindings == shape->subs ? 0 : -1;
}

static int check_listing(char *listing, const char fp[41], const key_shape *shape) {
    unsigned primary = 0, uids = 0, subs = 0, certs = 0, bindings = 0;
    int first_fp = 0;
    char *save = NULL;
    for (char *line = strtok_r(listing, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *f[32];
        size_t n = fields(line, f, 32);
        if (!strcmp(f[0], "pub")) {
            if (n < 12 || ++primary != 1 || strpbrk(f[1], "ired") || !strchr(f[11], 's')) return -1;
        } else if (!strcmp(f[0], "fpr") && !first_fp) {
            if (n < 10 || strcmp(f[9], fp)) return -1;
            first_fp = 1;
        } else if (!strcmp(f[0], "uid")) {
            if (n < 10 || strpbrk(f[1], "ired")) return -1;
            uids++;
        } else if (!strcmp(f[0], "sub")) {
            if (n < 12 || strpbrk(f[1], "ired")) return -1;
            subs++;
        } else if (!strcmp(f[0], "sig")) {
            if (n < 13 || strcmp(f[1], "!") || strcmp(f[12], fp)) return -1;
            if (!strncmp(f[10], "13", 2))
                certs++;
            else if (!strncmp(f[10], "18", 2))
                bindings++;
            else
                return -1;
        }
    }
    return primary == 1 && first_fp && uids == shape->uids && subs == shape->subs && certs == shape->certs &&
                   bindings == shape->bindings
               ? 0
               : -1;
}

int gpg_verify_public(const pgp_buffer *public_key, const uint8_t expected[20], const pgp_buffer *proof,
                      const uint8_t *message, size_t message_len) {
    char home[MAX_PATH], reply[65536], fp[41], sigpath[MAX_PATH], messagepath[MAX_PATH], marker[80];
    int rc = -1;
    if (!public_key || !public_key->len || public_key->len > PGP_BUFFER_MAX || !expected ||
        ((proof == NULL) != (message == NULL)) || (proof && (!proof->len || proof->len > PGP_BUFFER_MAX)))
        return -1;
    key_shape shape;
    if (public_shape(public_key, &shape)) return -1;
    if (make_verify_dir(home, sizeof(home))) return -1;
    hex_encode(expected, 20, fp);
    const char *import[] = {"--status-fd", "1", "--import", NULL};
    if (run_gpg(home, import, public_key->data, public_key->len, reply, sizeof(reply))) goto done;
    snprintf(marker, sizeof(marker), "[GNUPG:] IMPORT_OK 1 %s", fp);
    if (!strstr(reply, marker)) goto done;
    const char *check[] = {"--with-colons", "--fixed-list-mode", "--with-fingerprint", "--no-sig-cache",
                           "--check-sigs", fp, NULL};
    if (run_gpg(home, check, NULL, 0, reply, sizeof(reply)) || check_listing(reply, fp, &shape)) goto done;
    if (proof) {
        snprintf(sigpath, sizeof(sigpath), "%s\\proof.sig", home);
        snprintf(messagepath, sizeof(messagepath), "%s\\proof.message", home);
        if (write_new_file(sigpath, proof->data, proof->len, 0) ||
            write_new_file(messagepath, message, message_len, 0))
            goto done;
        const char *verify[] = {"--status-fd", "1", "--verify", sigpath, messagepath, NULL};
        if (run_gpg(home, verify, NULL, 0, reply, sizeof(reply))) goto done;
        snprintf(marker, sizeof(marker), "[GNUPG:] VALIDSIG %s ", fp);
        if (!strstr(reply, marker)) goto done;
    }
    rc = 0;
done:
    remove_tree(home);
    return rc;
}

int output_key(const gv_config *config, const gv_candidate *candidate, const char *passphrase) {
    pgp_buffer pub = {.len = 0}, secret = {.len = 0}, proof = {.len = 0};
    char pubarmor[24000], secretarmor[24000], fp[41], pubname[64], secretname[64];
    char pubpath[MAX_PATH], secretpath[MAX_PATH];
    size_t publen = 0, secretlen = 0;
    int rc = -1, made_pub = 0, made_secret = 0;
    const void *pubdata = NULL, *secretdata = NULL;
    const uint8_t message[] = "gpg-vanity independent secret possession proof v1\n";
    if (!config || !candidate || (!config->unprotected && (!passphrase || !*passphrase)) ||
        pgp_build_key(candidate, config->uid, config->encryption_subkey, passphrase, &pub, &secret) ||
        pgp_sign_detached(candidate, message, sizeof(message) - 1, &proof))
        goto done;
    if (gpg_verify_public(&pub, candidate->fingerprint, &proof, message, sizeof(message) - 1)) {
        fputs("GnuPG public import, self-signature, or possession proof failed; key not exported\n", stderr);
        goto done;
    }
    pubdata = pub.data;
    secretdata = secret.data;
    publen = pub.len;
    secretlen = secret.len;
    if (gv_interrupted) goto done;
    if (config->armor) {
        if (pgp_armor(&pub, false, pubarmor, sizeof(pubarmor), &publen) ||
            pgp_armor(&secret, true, secretarmor, sizeof(secretarmor), &secretlen))
            goto done;
        pubdata = pubarmor;
        secretdata = secretarmor;
    }
    if (!CreateDirectoryA(config->output_dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        fputs("output directory\n", stderr);
        goto done;
    }
    hex_encode(candidate->fingerprint, 20, fp);
    snprintf(pubname, sizeof(pubname), "%s-public.%s", fp, config->armor ? "asc" : "pgp");
    snprintf(secretname, sizeof(secretname), "%s-private.%s", fp, config->armor ? "asc" : "pgp");
    snprintf(pubpath, sizeof(pubpath), "%s\\%s", config->output_dir, pubname);
    snprintf(secretpath, sizeof(secretpath), "%s\\%s", config->output_dir, secretname);
    if (write_new_file(pubpath, pubdata, publen, 0)) {
        fputs("public key output\n", stderr);
        goto done;
    }
    made_pub = 1;
    if (gv_interrupted || write_new_file(secretpath, secretdata, secretlen, 1)) {
        fputs("private key output\n", stderr);
        goto done;
    }
    made_secret = 1;
    printf("Fingerprint: %s\nLong Key ID: %s\nPublic: %s\\%s\nPrivate: %s\\%s\n", fp, fp + 24, config->output_dir,
           pubname, config->output_dir, secretname);
    rc = 0;
done:
    if (rc && made_secret) DeleteFileA(secretpath);
    if (rc && made_pub) DeleteFileA(pubpath);
    secure_wipe(&secret, sizeof(secret));
    secure_wipe(secretarmor, sizeof(secretarmor));
    return rc;
}

int output_verify_file(const char *path) {
    pgp_buffer pub = {.len = 0};
    uint8_t fp[20];
    char hex[41];
    if (pgp_read_public(path, &pub, fp)) {
        fputs("cannot parse supported OpenPGP v4 key file\n", stderr);
        return -1;
    }
    if (gpg_verify_public(&pub, fp, NULL, NULL, 0)) {
        fputs("GnuPG public import or self-signature validation failed\n", stderr);
        return -1;
    }
    hex_encode(fp, 20, hex);
    printf("Verified public fingerprint and self-signatures: %s\n", hex);
    puts("Secret packets, if present, were not imported or decrypted.");
    return 0;
}

static int read_line_handle(HANDLE handle, char *out, size_t cap) {
    if (cap < 2) return -1;
    size_t n = 0;
    int overflow = 0;
    for (;;) {
        if (gv_interrupted) return -1;
        char c;
        DWORD got = 0;
        if (!ReadFile(handle, &c, 1, &got, NULL)) return -1;
        if (!got || c == '\n') break;
        if (c == 0) return -1;
        if (n + 1 < cap) out[n++] = c;
        else overflow = 1;
    }
    if (n && out[n - 1] == '\r') n--;
    out[n] = 0;
    return n && !overflow ? 0 : -1;
}

static int read_line_fd(int fd, char *out, size_t cap) {
    if (cap < 2) return -1;
    size_t n = 0;
    int overflow = 0;
    for (;;) {
        if (gv_interrupted) return -1;
        unsigned char c;
        int got = _read(fd, &c, 1);
        if (got < 0) return -1;
        if (!got || c == '\n') break;
        if (c == 0) return -1;
        if (n + 1 < cap) out[n++] = (char)c;
        else overflow = 1;
    }
    if (n && out[n - 1] == '\r') n--;
    out[n] = 0;
    return n && !overflow ? 0 : -1;
}

int read_passphrase(int fd, char *out, size_t cap) {
    if (!out || cap < 2) return -1;
    if (fd >= 0) {
        int rc = read_line_fd(fd, out, cap);
        if (rc) secure_wipe(out, cap);
        return rc;
    }
    HANDLE terminal = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                  OPEN_EXISTING, 0, NULL);
    HANDLE screen = CreateFileA("CONOUT$", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0,
                                NULL);
    if (terminal == INVALID_HANDLE_VALUE || screen == INVALID_HANDLE_VALUE) {
        if (terminal != INVALID_HANDLE_VALUE) CloseHandle(terminal);
        if (screen != INVALID_HANDLE_VALUE) CloseHandle(screen);
        return -1;
    }
    DWORD mode = 0, wrote = 0;
    int rc = -1, changed = 0;
    char confirm[1025] = {0};
    if (!GetConsoleMode(terminal, &mode) ||
        !SetConsoleMode(terminal, (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT))
        goto done;
    changed = 1;
    if (!WriteFile(screen, "Export passphrase: ", 19, &wrote, NULL) || wrote != 19 || read_line_handle(terminal, out, cap) ||
        !WriteFile(screen, "\nRepeat passphrase: ", 20, &wrote, NULL) || wrote != 20 ||
        read_line_handle(terminal, confirm, sizeof(confirm)))
        goto done;
    if (!strcmp(out, confirm)) rc = 0;
done:
    if (changed) {
        SetConsoleMode(terminal, mode);
        WriteFile(screen, "\n", 1, &wrote, NULL);
    }
    CloseHandle(terminal);
    CloseHandle(screen);
    secure_wipe(confirm, sizeof(confirm));
    if (rc) secure_wipe(out, cap);
    return rc;
}
#endif
