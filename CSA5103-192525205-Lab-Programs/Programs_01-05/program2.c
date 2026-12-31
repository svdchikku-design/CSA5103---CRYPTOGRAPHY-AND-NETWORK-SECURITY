#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
void readline(const char *msg, char *s, int n) {
    printf("%s", msg); fflush(stdout);
    if (!fgets(s, n, stdin)) s[0] = 0;
    s[strcspn(s, "\r\n")] = 0;
}
int main(void) {
    const char *key = "QWERTYUIOPASDFGHJKLZXCVBNM";
    char p[200], c[200], d[200]; int i;
    readline("Enter plaintext: ", p, sizeof p);
    for (i = 0; p[i]; i++) {
        if (isalpha((unsigned char)p[i])) {
            char e = key[toupper((unsigned char)p[i]) - 'A'];
            c[i] = islower((unsigned char)p[i]) ? tolower(e) : e;
        } else c[i] = p[i];
    }
    c[i] = 0;
    for (i = 0; c[i]; i++) {
        if (isalpha((unsigned char)c[i])) {
            char x = (char)(strchr(key, toupper((unsigned char)c[i])) - key) + 'A';
            d[i] = islower((unsigned char)c[i]) ? tolower(x) : x;
        } else d[i] = c[i];
    }
    d[i] = 0;
    printf("Cipher alphabet: %s\n", key);
    printf("Encrypted text : %s\nDecrypted text : %s\n", c, d);
    return 0;
}
