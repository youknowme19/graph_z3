#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* 1. Normal (safe) function: explicit bounds check before bounded copy */
void process_safe_note(const char *input, size_t len) {
    char safe_buf[32];
    if (len >= sizeof(safe_buf)) {
        printf("Note rejected: exceeds safe buffer limit\n");
        return;
    }
    strncpy(safe_buf, input, sizeof(safe_buf) - 1);
    safe_buf[sizeof(safe_buf) - 1] = '\0';
    printf("Safe note: %s\n", safe_buf);
}

/* 2. Vulnerable Function A (CWE-120/121): unbounded stack buffer copy */
void copy_user_tag(const char *input) {
    char tag_buf[16];
    strcpy(tag_buf, input);
    printf("Tag: %s\n", tag_buf);
}

/* 3. Vulnerable Function B (CWE-134): uncontrolled format string */
void log_user_banner(const char *input) {
    printf(input);
}

int main(void) {
    char input_buf[128] = {0};
    ssize_t n = read(0, input_buf, sizeof(input_buf) - 1);
    if (n <= 1) {
        return 0;
    }
    input_buf[n] = '\0';

    if (input_buf[0] == 'S') {
        process_safe_note(input_buf + 1, (size_t)(n - 1));
    } else if (input_buf[0] == 'B') {
        copy_user_tag(input_buf + 1);
    } else if (input_buf[0] == 'F') {
        log_user_banner(input_buf + 1);
    }
    return 0;
}
