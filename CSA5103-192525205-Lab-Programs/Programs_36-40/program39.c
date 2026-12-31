#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
void readline(const char *msg, char *s, int n) {
    printf("%s", msg); fflush(stdout);
    if (!fgets(s, n, stdin)) s[0] = 0;
    s[strcspn(s, "\r\n")] = 0;
}
const double F[26] = {8.17,1.49,2.78,4.25,12.70,2.23,2.02,6.09,6.97,0.15,0.77,
    4.03,2.41,6.75,7.51,1.93,0.10,5.99,6.33,9.06,2.76,0.98,2.36,0.15,1.97,0.07};
int main(void) {
    char c[500]; int count[26] = {0}, n = 0, i, k, top, used[26] = {0};
    double score[26];
    readline("Enter ciphertext: ", c, sizeof c);
    printf("How many top plaintexts? "); fflush(stdout);
    if (scanf("%d", &top) != 1) return 1;
    if (top > 26) top = 26;
    for (i = 0; c[i]; i++)
        if (isalpha((unsigned char)c[i])) { count[toupper((unsigned char)c[i]) - 'A']++; n++; }
    if (!n) return 1;
    for (k = 0; k < 26; k++) {                       /* chi-square: lower is better */
        score[k] = 0;
        for (i = 0; i < 26; i++) {
            double e = n * F[i] / 100, d = count[(i + k) % 26] - e;
            score[k] += d * d / e;
        }
    }
    printf("\nRank Key  Score    Plaintext\n");
    for (i = 0; i < top; i++) {
        int best = -1, j;
        for (k = 0; k < 26; k++) if (!used[k] && (best < 0 || score[k] < score[best])) best = k;
        used[best] = 1;
        printf("%3d  %3d  %7.1f  ", i + 1, best, score[best]);
        for (j = 0; c[j]; j++) {
            unsigned char x = c[j];
            putchar(isalpha(x) ? (toupper(x) - 'A' - best + 26) % 26 + 'A' : x);
        }
        printf("\n");
    }
    return 0;
}
