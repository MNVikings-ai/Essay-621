#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define MAX_USERS 32
#define NAME_CAP 33
#define PASS_CAP 129
#define ITERATIONS 600000

typedef struct {
    int used;
    char account[NAME_CAP], fullname[66];
    unsigned char salt[16], hash[32];
} User;
static User users[MAX_USERS], admin;
static FILE *terminal;
static int audit_fd = -1;
static struct termios saved_term;
static volatile sig_atomic_t hidden;

static void restore(void) {
    if (hidden) {
        if (tcsetattr(fileno(terminal), TCSANOW, &saved_term) != 0)
            _exit(EXIT_FAILURE);
        hidden = 0;
    }
}
static void stop(int sig) {
    restore();
    _exit(128 + sig);
}
static void fail(const char *message) {
    restore();
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}
/* Consume the entire line, even on overflow. Embedded NUL/control/non-ASCII
   bytes are rejected, never silently truncated into a valid value. */
static int input(const char *prompt, char *out, size_t cap, int secret) {
    size_t n = 0;
    int bad = 0, c;
    struct termios t;
    memset(out, 0, cap);
    if (secret) {
        if (tcgetattr(fileno(terminal), &saved_term) != 0)
            fail("Cannot secure terminal input.");
        t = saved_term;
        t.c_lflag &= (tcflag_t)~(ECHO | ECHONL);
        hidden = 1;
        if (tcsetattr(fileno(terminal), TCSAFLUSH, &t) != 0)
            fail("Cannot disable terminal echo.");
    }
    fprintf(terminal, "%s", prompt);
    fflush(terminal);
    while ((c = fgetc(terminal)) != '\n' && c != EOF) {
        if (c < 32 || c > 126) bad = 1;
        if (n + 1 < cap) out[n++] = (char)c;
        else bad = 1;
    }
    if (secret) {
        restore();
        fputc('\n', terminal);
    }
    if (c == EOF) fail("Terminal input ended.");
    if (bad) OPENSSL_cleanse(out, cap);
    return !bad && n > 0;
}
static int lower(int c) { return c >= 'a' && c <= 'z'; }
static int upper(int c) { return c >= 'A' && c <= 'Z'; }
static int digit(int c) { return c >= '0' && c <= '9'; }
static int account_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || n > 32 || !lower(s[0])) return 0;
    for (size_t i = 1; i < n; ++i)
        if (!lower(s[i]) && !digit(s[i]) && s[i] != '_' &&
            s[i] != '-' && s[i] != '.') return 0;
    return 1;
}
/* Deliberately limited ASCII name policy: Lastname,Firstname. */
static int fullname_ok(const char *s) {
    size_t part = 0;
    int commas = 0;
    for (; *s; ++s) {
        if (*s == ',') {
            if (++commas != 1 || part == 0) return 0;
            part = 0;
        } else {
            if (!lower(*s) && !upper(*s) && *s != '-' && *s != '\'') return 0;
            if (part == 0 && !lower(*s) && !upper(*s)) return 0;
            if (++part > 32) return 0;
        }
    }
    return commas == 1 && part > 0;
}
static int password_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 12 || n > 128) return 0;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)s[i] < 33 || (unsigned char)s[i] > 126) return 0;
    return 1;
}
static void derive(const char *password, const unsigned char *salt,
                   unsigned char *hash) {
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, 16,
                         ITERATIONS, EVP_sha256(), 32, hash) != 1)
        fail("Password derivation failed.");
}
static int set_password(User *u) {
    char p[PASS_CAP], confirm[PASS_CAP];
    int a = input("Password (12-128 printable non-space ASCII characters): ",
                  p, sizeof p, 1);
    int b = input("Confirm password: ", confirm, sizeof confirm, 1);
    int ok = a && b && password_ok(p) && strcmp(p, confirm) == 0;
    if (ok) {
        if (RAND_bytes(u->salt, sizeof u->salt) != 1) fail("Random source failed.");
        derive(p, u->salt, u->hash);
    }
    OPENSSL_cleanse(p, sizeof p);
    OPENSSL_cleanse(confirm, sizeof confirm);
    return ok;
}
static void open_audit(void) {
    struct stat st;
    audit_fd = open("sim_ad.audit", O_WRONLY | O_APPEND | O_CREAT |
                    O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (audit_fd < 0 || fstat(audit_fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_nlink != 1 ||
        flock(audit_fd, LOCK_EX | LOCK_NB) != 0)
        fail("Audit file must be a private, owned regular file, not in use.");
}
/* Only fixed event/status strings and validated account identifiers reach
   this sink. Invalid raw input and all passwords are NEVER logged. */
static void audit(const char *event, const char *status,
                  const char *actor, const char *target) {
    char line[512];
    if (!account_ok(actor) || !account_ok(target)) fail("Unsafe audit identifier.");
    int n = snprintf(line, sizeof line,
        "{\"time\":%lld,\"event\":\"%s\",\"status\":\"%s\","
        "\"actor\":\"%s\",\"target\":\"%s\"}\n",
        (long long)time(NULL), event, status, actor, target);
    if (n < 0 || (size_t)n >= sizeof line) fail("Audit record overflow.");
    size_t done = 0;
    while (done < (size_t)n) {
        ssize_t w = write(audit_fd, line + done, (size_t)n - done);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) fail("Audit write failed; stopping.");
        done += (size_t)w;
    }
    if (fsync(audit_fd) != 0) fail("Audit sync failed; stopping.");
}
static int authenticate(void) {
    for (int attempt = 0; attempt < 3; ++attempt) {
        char name[NAME_CAP], p[PASS_CAP];
        unsigned char hash[32];
        int a = input("Administrator account: ", name, sizeof name, 0);
        int b = input("Administrator password: ", p, sizeof p, 1);
        /* Derive even for an invalid/unknown account. */
        derive(p, admin.salt, hash);
        int match = CRYPTO_memcmp(hash, admin.hash, sizeof hash) == 0;
        int ok = a && b && account_ok(name) && password_ok(p) &&
                 strcmp(name, admin.account) == 0 && match;
        OPENSSL_cleanse(p, sizeof p);
        OPENSSL_cleanse(hash, sizeof hash);
        audit("authentication", ok ? "success" : "failure",
              a && account_ok(name) ? name : "unknown", "none");
        if (ok) return 1;
        fputs("Authentication failed.\n", terminal);
    }
    return 0;
}
int main(void) {
    umask(077);
    terminal = fopen("/dev/tty", "r+");
    if (!terminal || !isatty(fileno(terminal))) fail("An interactive terminal is required.");
    setvbuf(terminal, NULL, _IONBF, 0);
    atexit(restore);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = stop;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGHUP, &sa, NULL) != 0)
        fail("Cannot install terminal cleanup handlers.");
    /* Avoid leaving a suspended terminal with echo disabled. */
    if (signal(SIGTSTP, SIG_IGN) == SIG_ERR)
        fail("Cannot configure terminal signal handling.");
    open_audit();
    fputs("In-memory directory simulation. Trusted local operator sets up this\n"
          "session's administrator; accounts disappear on exit.\n", terminal);
    if (!input("New administrator account (3-32 lowercase letters/digits/._-, starts with letter): ",
               admin.account, sizeof admin.account, 0) ||
        !account_ok(admin.account) || !set_password(&admin)) {
        audit("setup", "rejected", "unknown", "none");
        fail("Invalid administrator credentials.");
    }
    audit("setup", "success", admin.account, "none");
    for (;;) {
        char action[8], name[NAME_CAP];
        if (!input("Action (create/delete/quit): ", action, sizeof action, 0)) continue;
        if (strcmp(action, "quit") == 0) break;
        int create = strcmp(action, "create") == 0;
        if (!create && strcmp(action, "delete") != 0) {
            fputs("Invalid action.\n", terminal);
            continue;
        }
        if (!authenticate()) fail("Too many failed attempts; session ended.");
        const char *event = create ? "user_create" : "user_delete";
        if (!input("Target account: ", name, sizeof name, 0) || !account_ok(name)) {
            audit(event, "invalid_input", admin.account, "unknown");
            fputs("Invalid account.\n", terminal);
            continue;
        }
        int found = -1, free_slot = -1;
        for (int i = 0; i < MAX_USERS; ++i) {
            if (users[i].used && strcmp(users[i].account, name) == 0) found = i;
            if (!users[i].used && free_slot == -1) free_slot = i;
        }
        const char *error = NULL;
        if (strcmp(name, admin.account) == 0) error = "reserved_account";
        else if (create && found >= 0) error = "already_exists";
        else if (!create && found < 0) error = "not_found";
        else if (create && free_slot < 0) error = "directory_full";
        if (error) {
            audit(event, error, admin.account, name);
            fprintf(terminal, "Rejected: %s\n", error);
            continue;
        }
        if (create) {
            User candidate = {0};
            strcpy(candidate.account, name); /* Same bounded capacity. */
            if (!input("Name (Lastname,Firstname; each 1-32 letters/apostrophes/hyphens): ",
                       candidate.fullname, sizeof candidate.fullname, 0) ||
                !fullname_ok(candidate.fullname) || !set_password(&candidate)) {
                audit(event, "invalid_input", admin.account, name);
                OPENSSL_cleanse(&candidate, sizeof candidate);
                fputs("Invalid name or password.\n", terminal);
                continue;
            }
            audit(event, "accepted", admin.account, name);
            candidate.used = 1;
            users[free_slot] = candidate;
            OPENSSL_cleanse(&candidate, sizeof candidate);
            fputs("User created.\n", terminal);
        } else {
            audit(event, "accepted", admin.account, name);
            OPENSSL_cleanse(&users[found], sizeof users[found]);
            fputs("User deleted.\n", terminal);
        }
    }
    OPENSSL_cleanse(&admin, sizeof admin);
    OPENSSL_cleanse(users, sizeof users);
    close(audit_fd);
    fclose(terminal);
    return 0;
}