#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
int main(void) {
    const char *msg = "meet me at the usual place at ten rather than eight oclock";
    int K[2][2] = {{9, 4}, {5, 7}}, I[2][2];
    int p[200], c[200], n = 0, i, det, di;
    for (i = 0; msg[i]; i++) if (isalpha((unsigned char)msg[i])) p[n++] = msg[i] - 'a';
    if (n % 2) p[n++] = 'x' - 'a';
    det = ((K[0][0]*K[1][1] - K[0][1]*K[1][0]) % 26 + 26) % 26;
    for (di = 1; (det * di) % 26 != 1; di++) ;
    I[0][0] = di * K[1][1] % 26;          I[0][1] = di * (26 - K[0][1]) % 26;
    I[1][0] = di * (26 - K[1][0]) % 26;   I[1][1] = di * K[0][0] % 26;
    printf("(a) ENCRYPTION  C = K x P mod 26,  K = [9 4; 5 7]\n");
    for (i = 0; i < n; i += 2) {
        int x = 9*p[i] + 4*p[i+1], y = 5*p[i] + 7*p[i+1];
        c[i] = x % 26; c[i+1] = y % 26;
        printf("%c%c (%2d,%2d): (%3d,%3d) mod 26 = (%2d,%2d) %c%c\n",
               p[i]+'a', p[i+1]+'a', p[i], p[i+1], x, y, c[i], c[i+1], c[i]+'A', c[i+1]+'A');
    }
    printf("Ciphertext: "); for (i = 0; i < n; i++) putchar(c[i] + 'A');
    printf("\n\n(b) DECRYPTION  det = %d, det^-1 = %d, K^-1 = [%d %d; %d %d]\n",
           det, di, I[0][0], I[0][1], I[1][0], I[1][1]);
    for (i = 0; i < n; i += 2) {
        int x = I[0][0]*c[i] + I[0][1]*c[i+1], y = I[1][0]*c[i] + I[1][1]*c[i+1];
        p[i] = x % 26; p[i+1] = y % 26;
        printf("%c%c: (%3d,%3d) mod 26 = (%2d,%2d) %c%c\n",
               c[i]+'A', c[i+1]+'A', x, y, p[i], p[i+1], p[i]+'a', p[i+1]+'a');
    }
    printf("Plaintext: "); for (i = 0; i < n; i++) putchar(p[i] + 'a');
    printf("\n");
    return 0;
}
