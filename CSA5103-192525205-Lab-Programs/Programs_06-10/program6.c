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
    int c1 = 'B' - 'A', c2 = 'U' - 'A';   /* two most frequent cipher letters */
    int p1 = 'E' - 'A', p2 = 'T' - 'A';   /* two most frequent English letters */
    int a, b, inv, i;
    char ct[200];
    for (a = 1; a < 26; a++) {
        if (a % 2 == 0 || a == 13) continue;
        for (b = 0; b < 26; b++)
            if ((a * p1 + b) % 26 == c1 && (a * p2 + b) % 26 == c2) goto found;
    }
    printf("No solution\n"); return 1;
found:
    printf("Assume E -> B and T -> U\n");
    printf("4a + b = 1 (mod 26),  19a + b = 20 (mod 26)\n");
    printf("Key found: a = %d, b = %d\n", a, b);
    for (inv = 1; (a * inv) % 26 != 1; inv++) ;
    printf("Decryption: p = %d * (C - %d) mod 26\n\n", inv, b);
    readline("Enter ciphertext to decrypt: ", ct, sizeof ct);
    printf("Plaintext: ");
    for (i = 0; ct[i]; i++)
        if (isalpha((unsigned char)ct[i]))
            putchar(inv * (toupper((unsigned char)ct[i]) - 'A' - b + 26) % 26 + 'A');
        else putchar(ct[i]);
    printf("\n");
    return 0;
}
