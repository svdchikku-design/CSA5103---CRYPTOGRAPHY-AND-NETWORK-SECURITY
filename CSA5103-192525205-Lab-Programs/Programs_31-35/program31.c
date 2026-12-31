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
typedef unsigned long long u64;
u64 subkey(u64 L) {
    u64 r = L << 1;
    if (L >> 63) r ^= 0x1B;          /* constant for 64-bit blocks */
    return r;
}
int main(void) {
    u32 v[2] = {0, 0}; u64 L, K1, K2;
    encrypt(v);
    L = ((u64)v[0] << 32) | v[1];
    K1 = subkey(L); K2 = subkey(K1);
    printf("L  = E(K, 0) = %016llX\nK1 = %016llX\nK2 = %016llX\n\n", L, K1, K2);
    printf("(a) Constants: 64-bit block  Rb = 0x1B (x^4 + x^3 + x + 1)\n");
    printf("               128-bit block Rb = 0x87 (x^7 + x^2 + x + 1)\n");
    printf("(b) A left shift multiplies by x in GF(2^b). If the top bit was 1 the\n");
    printf("    result overflows, and XOR with Rb reduces it modulo the field polynomial.\n");
    return 0;
}
