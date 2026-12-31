#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
void readline(const char *msg, char *s, int n) {
    printf("%s", msg); fflush(stdout);
    if (!fgets(s, n, stdin)) s[0] = 0;
    s[strcspn(s, "\r\n")] = 0;
}
char M[5][5];
void buildMatrix(const char *key) {
    int used[26] = {0}, n = 0, i;
    char all[300];
    used['J' - 'A'] = 1;
    sprintf(all, "%sABCDEFGHIKLMNOPQRSTUVWXYZ", key);
    for (i = 0; all[i]; i++) {
        int c = toupper((unsigned char)all[i]);
        if (c == 'J') c = 'I';
        if (c >= 'A' && c <= 'Z' && !used[c - 'A']) {
            used[c - 'A'] = 1; M[n / 5][n % 5] = c; n++;
        }
    }
}
void showMatrix(void) {
    int i, j;
    printf("Playfair matrix:\n");
    for (i = 0; i < 5; i++) {
        for (j = 0; j < 5; j++) printf(" %c", M[i][j]);
        printf("\n");
    }
}
void find(char c, int *r, int *col) {
    int i;
    if (c == 'J') c = 'I';
    for (i = 0; i < 25; i++)
        if (M[i / 5][i % 5] == c) { *r = i / 5; *col = i % 5; }
}
/* d = 1 to encrypt, d = 4 to decrypt */
void pairs(const char *in, char *out, int d) {
    int i, r1, c1, r2, c2;
    for (i = 0; in[i] && in[i + 1]; i += 2) {
        find(in[i], &r1, &c1); find(in[i + 1], &r2, &c2);
        if (r1 == r2)      { out[i] = M[r1][(c1 + d) % 5]; out[i+1] = M[r2][(c2 + d) % 5]; }
        else if (c1 == c2) { out[i] = M[(r1 + d) % 5][c1]; out[i+1] = M[(r2 + d) % 5][c2]; }
        else               { out[i] = M[r1][c2];           out[i+1] = M[r2][c1]; }
    }
    out[i] = 0;
}
void prepare(const char *in, char *out) {
    char t[600]; int n = 0, m = 0, i;
    for (i = 0; in[i]; i++)
        if (isalpha((unsigned char)in[i])) {
            int c = toupper((unsigned char)in[i]);
            t[n++] = c == 'J' ? 'I' : c;
        }
    for (i = 0; i < n; ) {
        out[m++] = t[i];
        if (i + 1 < n && t[i + 1] != t[i]) { out[m++] = t[i + 1]; i += 2; }
        else { out[m++] = t[i] == 'X' ? 'Q' : 'X'; i++; }
    }
    out[m] = 0;
}
int main(void) {
    char key[100], p[200], t[600], c[600], d[600];
    readline("Enter keyword: ", key, sizeof key);
    readline("Enter plaintext: ", p, sizeof p);
    buildMatrix(key); showMatrix();
    prepare(p, t); pairs(t, c, 1); pairs(c, d, 4);
    printf("Prepared text : %s\nEncrypted text: %s\nDecrypted text: %s\n", t, c, d);
    return 0;
}
