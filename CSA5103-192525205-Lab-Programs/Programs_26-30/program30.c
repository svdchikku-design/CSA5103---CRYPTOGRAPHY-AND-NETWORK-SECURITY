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
void mac(u32 m[][2], int n, u32 t[2]) {
    int i; t[0] = t[1] = 0;
    for (i = 0; i < n; i++) { t[0] ^= m[i][0]; t[1] ^= m[i][1]; encrypt(t); }
}
int main(void) {
    u32 x[1][2] = {{0x48656C6C, 0x6F212121}}, two[2][2], t[2], t2[2];
    mac(x, 1, t);
    two[0][0] = x[0][0];        two[0][1] = x[0][1];
    two[1][0] = x[0][0] ^ t[0]; two[1][1] = x[0][1] ^ t[1];
    mac(two, 2, t2);
    printf("X           = %08X %08X\nT = MAC(X)  = %08X %08X\n\n", x[0][0], x[0][1], t[0], t[1]);
    printf("Forged message X || (X xor T):\n  %08X %08X  %08X %08X\n", two[0][0], two[0][1], two[1][0], two[1][1]);
    printf("MAC of forged message = %08X %08X\n\n", t2[0], t2[1]);
    printf("%s\n", memcmp(t, t2, 8) ? "Tags differ" : "Same tag T: forgery succeeds without knowing the key.");
    return 0;
}
