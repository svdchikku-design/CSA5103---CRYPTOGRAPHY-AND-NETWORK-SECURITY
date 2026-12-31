#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef unsigned int u32;
/* XTEA: a small standard 64-bit block cipher used for the demonstration */
static const u32 KEY[4] = {0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210};
void encrypt(u32 v[2]) {
    u32 a = v[0], b = v[1], s = 0; int i;
    for (i = 0; i < 32; i++) {
        a += (((b << 4) ^ (b >> 5)) + b) ^ (s + KEY[s & 3]); s += 0x9E3779B9;
        b += (((a << 4) ^ (a >> 5)) + a) ^ (s + KEY[(s >> 11) & 3]);
    }
    v[0] = a; v[1] = b;
}
void decrypt(u32 v[2]) {
    u32 a = v[0], b = v[1], s = 0x9E3779B9u * 32; int i;
    for (i = 0; i < 32; i++) {
        b -= (((a << 4) ^ (a >> 5)) + a) ^ (s + KEY[(s >> 11) & 3]); s -= 0x9E3779B9;
        a -= (((b << 4) ^ (b >> 5)) + b) ^ (s + KEY[s & 3]);
    }
    v[0] = a; v[1] = b;
}
#define N 4
void run(u32 in[N][2], u32 out[N][2], int cbc, int dec) {
    u32 prev[2] = {0x11223344, 0x55667788}; int i;
    for (i = 0; i < N; i++) {
        u32 v[2] = {in[i][0], in[i][1]};
        if (cbc && !dec) { v[0] ^= prev[0]; v[1] ^= prev[1]; }
        if (dec) decrypt(v); else encrypt(v);
        if (cbc && dec) { v[0] ^= prev[0]; v[1] ^= prev[1]; }
        out[i][0] = v[0]; out[i][1] = v[1];
        if (cbc) { prev[0] = dec ? in[i][0] : v[0]; prev[1] = dec ? in[i][1] : v[1]; }
    }
}
int main(void) {
    u32 p[N][2] = {{1, 1}, {2, 2}, {3, 3}, {4, 4}}, c[N][2], d[N][2], c2[N][2];
    int mode, i;
    for (mode = 0; mode < 2; mode++) {
        run(p, c, mode, 0);
        c[0][0] ^= 1;                                  /* 1-bit transmission error in C1 */
        run(c, d, mode, 1);
        printf("%s: bit error in C1\n", mode ? "CBC" : "ECB");
        for (i = 0; i < N; i++)
            printf("  P%d = %08X %08X  %s\n", i + 1, d[i][0], d[i][1],
                   memcmp(d[i], p[i], 8) ? "CORRUPTED" : "ok");
    }
    run(p, c, 1, 0);
    p[0][0] ^= 1;                                      /* error in source P1 */
    run(p, c2, 1, 0); run(c2, d, 1, 1);
    printf("\n(a) Blocks beyond P2 are not affected in CBC.\n");
    printf("(b) A bit error in source P1 changes these ciphertext blocks:");
    for (i = 0; i < N; i++) if (memcmp(c[i], c2[i], 8)) printf(" C%d", i + 1);
    printf("\n    At the receiver: %s\n", memcmp(d, p, sizeof p) ? "extra errors appear" :
           "all blocks decrypt to what was sent, so only the P1 error remains");
    return 0;
}
