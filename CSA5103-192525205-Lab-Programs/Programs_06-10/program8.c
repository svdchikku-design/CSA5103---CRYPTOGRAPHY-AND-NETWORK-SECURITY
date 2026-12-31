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
    char key[50], alpha[27], p[200], c[200];
    int used[26] = {0}, n = 0, i;
    readline("Enter keyword: ", key, sizeof key);
    for (i = 0; key[i]; i++) {
        int x = toupper((unsigned char)key[i]) - 'A';
        if (x >= 0 && x < 26 && !used[x]) { used[x] = 1; alpha[n++] = 'A' + x; }
    }
    for (i = 0; i < 26; i++) if (!used[i]) alpha[n++] = 'A' + i;
    alpha[26] = 0;
    printf("plain : ABCDEFGHIJKLMNOPQRSTUVWXYZ\ncipher: %s\n", alpha);
    readline("Enter plaintext: ", p, sizeof p);
    for (i = 0; p[i]; i++)
        c[i] = isalpha((unsigned char)p[i]) ? alpha[toupper((unsigned char)p[i]) - 'A'] : p[i];
    c[i] = 0;
    printf("Encrypted text: %s\nDecrypted text: ", c);
    for (i = 0; c[i]; i++)
        putchar(isalpha((unsigned char)c[i]) ? (char)(strchr(alpha, c[i]) - alpha) + 'A' : c[i]);
    printf("\n");
    return 0;
}
