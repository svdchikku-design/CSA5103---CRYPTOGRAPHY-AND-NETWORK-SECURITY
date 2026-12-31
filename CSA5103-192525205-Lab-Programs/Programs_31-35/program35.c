#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
int main(void) {
    const char *p = "sendmoremoney", *target = "cashnotneeded";
    int key[] = {9, 0, 1, 7, 23, 15, 21, 14, 11, 11, 2, 8, 9};
    int n = strlen(p), i; char c[50];
    for (i = 0; i < n; i++) c[i] = (p[i] - 'a' + key[i]) % 26 + 'A';
    c[n] = 0;
    printf("(a) Plaintext : %s\n    Key stream:", p);
    for (i = 0; i < n; i++) printf(" %d", key[i]);
    printf("\n    Ciphertext: %s\n\n", c);
    printf("(b) Target    : %s\n    New key   :", target);
    for (i = 0; i < n; i++) key[i] = ((c[i]-'A') - (target[i]-'a') + 26) % 26;
    for (i = 0; i < n; i++) printf(" %d", key[i]);
    printf("\n    Check     : ");
    for (i = 0; i < n; i++) putchar((c[i] - 'A' - key[i] + 26) % 26 + 'a');
    printf("\n");
    return 0;
}
