#include "pm3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_uid(const char *text, void *ctx) {
    (void) ctx;
    if (strstr(text, "Unique ID") != NULL) {
        printf("%s", text);
    }
}

int main(int argc, char *argv[]) {

    if (argc < 2) {
        printf("Usage: %s <port>\n", argv[0]);
        exit(-1);
    }

    pm3 *p;
    p = pm3_open(argv[1]);

    // Execute the command, output comes to print_uid() line by line
    pm3_console_stream(p, "hw status", print_uid, NULL, true);

    pm3_close(p);
}
