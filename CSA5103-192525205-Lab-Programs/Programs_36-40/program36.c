#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
void readline(const char *msg, char *s, int n) {
    printf("%s", msg); fflush(stdout);
    if (!fgets(s, n, stdin)) s[0] = 0;
    s[strcspn(s, "\r\n")] = 0;
}
int gcd(int a, int b) { return b ? gcd(b, a % b) : a; }
int main(void) {
    char p[200], c[200], d[200]; int a, b, i, inv;
    readline("Enter plaintext: ", p, sizeof p);
    printf("Enter a and b: "); fflush(stdout);
    if (scanf("%d %d", &a, &b) != 2 || a < 0) return 1;
    if (gcd(a, 26) != 1) { printf("a = %d is not allowed (gcd(a,26) != 1)\n", a); return 1; }
    for (inv = 1; (a * inv) % 26 != 1; inv++) ;
    b = ((b % 26) + 26) % 26;
    for (i = 0; p[i]; i++) {
        int u = isupper((unsigned char)p[i]) ? 'A' : 'a';
        if (isalpha((unsigned char)p[i])) {
            c[i] = (a * (p[i] - u) + b) % 26 + u;
            d[i] = inv * (c[i] - u - b + 26) % 26 + u;
        } else c[i] = d[i] = p[i];
    }
    c[i] = d[i] = 0;
    printf("Encrypted text: %s\nDecrypted text: %s\n", c, d);
    printf("\n(a) b has no limitation: it only shifts the result (26 distinct values).\n");
    printf("(b) Values of a NOT allowed (share a factor with 26):");
    for (i = 1; i < 26; i++) if (gcd(i, 26) != 1) printf(" %d", i);
    printf("\n");
    return 0;
}
