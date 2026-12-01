#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define MAX_USERS 100
#define USERNAME_LEN 33
#define NAME_LEN 61
#define PASSWORD_LEN 129
#define SALT_LEN 16
#define HASH_LEN 32
#define PBKDF2_ITERATIONS 310000

typedef struct {
    char username[USERNAME_LEN];
    char first[NAME_LEN];
    char last[NAME_LEN];
    unsigned char salt[SALT_LEN];
    unsigned char hash[HASH_LEN];
} User;

static User users[MAX_USERS];
static size_t user_count;
static FILE *audit_file;

static int read_line(const char *prompt, char *buf, size_t size, int secret) {
    struct termios old_term, new_term;
    int changed = 0;

    if (secret) {
        if (!isatty(STDIN_FILENO) || tcgetattr(STDIN_FILENO, &old_term) != 0)
            return 0;
        new_term = old_term;
        new_term.c_lflag &= (tcflag_t)~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_term) != 0)
            return 0;
        changed = 1;
    }

    fputs(prompt, stdout);
    fflush(stdout);

    char *result = fgets(buf, (int)size, stdin);

    if (changed) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
        fputc('\n', stdout);
        fflush(stdout);
    }

    if (!result)
        return 0;

    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n') {
        buf[--len] = '\0';
    } else if (!feof(stdin)) {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {}
        OPENSSL_cleanse(buf, size);
        return 0; /* overlong input */
    }

    if (len > 0 && buf[len - 1] == '\r')
        buf[--len] = '\0';

    return 1;
}

static int valid_username(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || n >= USERNAME_LEN || !isalnum((unsigned char)s[0]))
        return 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int valid_person_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= NAME_LEN || s[0] == ' ' || s[n - 1] == ' ')
        return 0;

    int has_letter = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (isalpha(c)) {
            has_letter = 1;
        } else if (c != ' ' && c != '\'' && c != '-') {
            return 0;
        }
    }
    return has_letter;
}

static int valid_password(const char *s) {
    size_t n = strlen(s);
    if (n < 12 || n >= PASSWORD_LEN)
        return 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e)
            return 0;
    }
    return 1;
}

static int derive_hash(const char *password,
                       const unsigned char salt[SALT_LEN],
                       unsigned char out[HASH_LEN]) {
    return PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                             salt, SALT_LEN, PBKDF2_ITERATIONS,
                             EVP_sha256(), HASH_LEN, out) == 1;
}

/* JSON-escape every field; user data can never add a newline or another record. */
static int json_string(const char *s) {
    if (fputc('"', audit_file) == EOF)
        return 0;

    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (fputc('\\', audit_file) == EOF ||
                fputc(*p, audit_file) == EOF)
                return 0;
        } else if (*p < 0x20) {
            if (fprintf(audit_file, "\\u%04x", (unsigned)*p) < 0)
                return 0;
        } else if (fputc(*p, audit_file) == EOF) {
            return 0;
        }
    }
    return fputc('"', audit_file) != EOF;
}

/* Event names and results are supplied only by the program, never by input. */
static int audit_event(const char *event, const char *actor,
                       const char *target, const char *result) {
    if (fprintf(audit_file, "{\"event\":") < 0 ||
        !json_string(event) ||
        fprintf(audit_file, ",\"actor\":") < 0 ||
        !json_string(actor) ||
        fprintf(audit_file, ",\"target\":") < 0 ||
        !json_string(target) ||
        fprintf(audit_file, ",\"result\":") < 0 ||
        !json_string(result) ||
        fprintf(audit_file, "}\n") < 0 ||
        fflush(audit_file) != 0 ||
        fsync(fileno(audit_file)) != 0)
        return 0;

    return 1;
}

static int find_user(const char *username) {
    for (size_t i = 0; i < user_count; i++)
        if (strcmp(users[i].username, username) == 0)
            return (int)i;
    return -1;
}

static int create_user(const char *actor) {
    char username[USERNAME_LEN], first[NAME_LEN], last[NAME_LEN];
    char password[PASSWORD_LEN], confirm[PASSWORD_LEN];
    User new_user = {0};

    if (!read_line("New account name: ", username, sizeof username, 0) ||
        !valid_username(username)) {
        puts("Invalid account name.");
        return 1;
    }
    if (find_user(username) >= 0) {
        puts("That account already exists.");
        return 1;
    }
    if (user_count >= MAX_USERS) {
        puts("User capacity reached.");
        return 1;
    }

    if (!read_line("First name: ", first, sizeof first, 0) ||
        !valid_person_name(first) ||
        !read_line("Last name: ", last, sizeof last, 0) ||
        !valid_person_name(last)) {
        puts("Invalid name.");
        return 1;
    }

    if (!read_line("New password (12–128 printable ASCII characters): ",
                   password, sizeof password, 1) ||
        !valid_password(password) ||
        !read_line("Confirm password: ", confirm, sizeof confirm, 1) ||
        strcmp(password, confirm) != 0) {
        puts("Invalid password or passwords do not match.");
        OPENSSL_cleanse(password, sizeof password);
        OPENSSL_cleanse(confirm, sizeof confirm);
        return 1;
    }

    if (RAND_bytes(new_user.salt, SALT_LEN) != 1 ||
        !derive_hash(password, new_user.salt, new_user.hash)) {
        puts("Could not securely prepare the password.");
        OPENSSL_cleanse(password, sizeof password);
        OPENSSL_cleanse(confirm, sizeof confirm);
        OPENSSL_cleanse(&new_user, sizeof new_user);
        return 0;
    }

    snprintf(new_user.username, sizeof new_user.username, "%s", username);
    snprintf(new_user.first, sizeof new_user.first, "%s", first);
    snprintf(new_user.last, sizeof new_user.last, "%s", last);

    OPENSSL_cleanse(password, sizeof password);
    OPENSSL_cleanse(confirm, sizeof confirm);

    users[user_count++] = new_user;
    if (!audit_event("user_create", actor, username, "success")) {
        fputs("Audit write failed; exiting.\n", stderr);
        return 0;
    }

    puts("User created.");
    return 1;
}

static int delete_user(const char *actor) {
    char username[USERNAME_LEN];

    if (!read_line("Account name to delete: ", username, sizeof username, 0) ||
        !valid_username(username)) {
        puts("Invalid account name.");
        return 1;
    }

    int index = find_user(username);
    if (index < 0) {
        puts("No such account.");
        return 1;
    }

    for (size_t i = (size_t)index; i + 1 < user_count; i++)
        users[i] = users[i + 1];

    OPENSSL_cleanse(&users[--user_count], sizeof users[0]);

    if (!audit_event("user_delete", actor, username, "success")) {
        fputs("Audit write failed; exiting.\n", stderr);
        return 0;
    }

    puts("User deleted.");
    return 1;
}

static int setup_operator(char *operator_name,
                          unsigned char salt[SALT_LEN],
                          unsigned char hash[HASH_LEN]) {
    char password[PASSWORD_LEN], confirm[PASSWORD_LEN];

    puts("First-run setup: create the in-memory operator account.");
    if (!read_line("Operator account name: ", operator_name,
                   USERNAME_LEN, 0) ||
        !valid_username(operator_name)) {
        puts("Invalid account name.");
        return 0;
    }

    if (!read_line("Operator password (12–128 printable ASCII characters): ",
                   password, sizeof password, 1) ||
        !valid_password(password) ||
        !read_line("Confirm password: ", confirm, sizeof confirm, 1) ||
        strcmp(password, confirm) != 0) {
        puts("Invalid password or passwords do not match.");
        OPENSSL_cleanse(password, sizeof password);
        OPENSSL_cleanse(confirm, sizeof confirm);
        return 0;
    }

    int ok = RAND_bytes(salt, SALT_LEN) == 1 &&
             derive_hash(password, salt, hash);

    OPENSSL_cleanse(password, sizeof password);
    OPENSSL_cleanse(confirm, sizeof confirm);
    return ok;
}

static int authenticate(const char *operator_name,
                        const unsigned char salt[SALT_LEN],
                        const unsigned char expected[HASH_LEN]) {
    char username[USERNAME_LEN], password[PASSWORD_LEN];
    unsigned char actual[HASH_LEN];

    for (int attempt = 0; attempt < 3; attempt++) {
        int input_ok = read_line("Operator account name: ", username,
                                 sizeof username, 0);
        if (!input_ok)
            snprintf(username, sizeof username, "%s", "invalid");

        int password_ok = read_line("Operator password: ", password,
                                    sizeof password, 1);
        if (!password_ok)
            password[0] = '\0';

        int hash_ok = derive_hash(password, salt, actual);
        int valid_name = input_ok && valid_username(username);
        int matches = hash_ok && valid_name &&
                      strcmp(username, operator_name) == 0 &&
                      CRYPTO_memcmp(actual, expected, HASH_LEN) == 0;

        OPENSSL_cleanse(password, sizeof password);
        OPENSSL_cleanse(actual, sizeof actual);

        if (!audit_event("authentication_attempt",
                         valid_name ? username : "invalid",
                         "", matches ? "success" : "failure")) {
            fputs("Audit write failed; exiting.\n", stderr);
            return -1;
        }

        if (matches)
            return 1;

        puts("Authentication failed.");
    }

    return 0;
}

int main(void) {
    char operator_name[USERNAME_LEN];
    unsigned char operator_salt[SALT_LEN], operator_hash[HASH_LEN];

    umask(077);
    int fd = open("simad-audit.jsonl",
                  O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW,
                  S_IRUSR | S_IWUSR);
    if (fd < 0) {
        perror("Cannot open audit file");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        fputs("Audit file must be a regular file accessible only by its owner.\n",
              stderr);
        close(fd);
        return 1;
    }

    audit_file = fdopen(fd, "a");
    if (!audit_file) {
        perror("fdopen");
        close(fd);
        return 1;
    }

    if (!setup_operator(operator_name, operator_salt, operator_hash)) {
        fputs("Operator setup failed.\n", stderr);
        fclose(audit_file);
        return 1;
    }

    int auth = authenticate(operator_name, operator_salt, operator_hash);
    if (auth != 1) {
        OPENSSL_cleanse(operator_hash, sizeof operator_hash);
        fclose(audit_file);
        return 1;
    }

    OPENSSL_cleanse(operator_hash, sizeof operator_hash);
    puts("Authenticated.");

    for (;;) {
        char choice[8];
        puts("\n1) Create user\n2) Delete user\n3) Exit");
        if (!read_line("Choice: ", choice, sizeof choice, 0))
            break;

        if (strcmp(choice, "1") == 0) {
            if (!create_user(operator_name))
                break;
        } else if (strcmp(choice, "2") == 0) {
            if (!delete_user(operator_name))
                break;
        } else if (strcmp(choice, "3") == 0) {
            break;
        } else {
            puts("Choose 1, 2, or 3.");
        }
    }

    OPENSSL_cleanse(users, sizeof users);
    fclose(audit_file);
    return 0;
}