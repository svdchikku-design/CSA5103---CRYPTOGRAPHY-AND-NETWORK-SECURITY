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
int main(void) {
    char p[200], c[200]; int k, i;
    readline("Enter plaintext: ", p, sizeof p);
    printf("Enter key k (1-25): "); fflush(stdout);
    if (scanf("%d", &k) != 1 || k < 1 || k > 25) { printf("Invalid key\n"); return 1; }
    for (i = 0; p[i]; i++) c[i] = shift(p[i], k);
    c[i] = 0;
    printf("Encrypted text: %s\n", c);
    for (i = 0; c[i]; i++) c[i] = shift(c[i], -k);
    printf("Decrypted text: %s\n", c);
    return 0;
}
