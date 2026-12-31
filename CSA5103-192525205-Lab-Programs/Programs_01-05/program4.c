#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
void readline(const char *msg, char *s, int n) {
    printf("%s", msg); fflush(stdout);
    if (!fgets(s, n, stdin)) s[0] = 0;
    s[strcspn(s, "\r\n")] = 0;
}
char shift(char c, int k) {
    if (isupper((unsigned char)c)) return (c - 'A' + k + 26) % 26 + 'A';
    if (islower((unsigned char)c)) return (c - 'a' + k + 26) % 26 + 'a';
    return c;
}
void vig(const char *in, const char *key, char *out, int sign) {
    int i, j = 0, n = strlen(key);
    for (i = 0; in[i]; i++) {
        if (isalpha((unsigned char)in[i]))
            out[i] = shift(in[i], sign * (toupper((unsigned char)key[j++ % n]) - 'A'));
        else out[i] = in[i];
    }
    out[i] = 0;
}
int main(void) {
    char p[200], k[50], c[200], d[200];
    readline("Enter plaintext: ", p, sizeof p);
    readline("Enter keyword (letters only): ", k, sizeof k);
    if (!k[0]) return 1;
    vig(p, k, c, 1); vig(c, k, d, -1);
    printf("Encrypted text: %s\nDecrypted text: %s\n", c, d);
    return 0;
}
