#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static const int P10[10] = {3,5,2,7,4,10,1,9,8,6}, P8[8] = {6,3,7,4,8,5,10,9};
static const int IP[8] = {2,6,3,1,4,8,5,7}, FPR[8] = {4,1,3,5,7,2,8,6};
static const int EP[8] = {4,1,2,3,2,3,4,1}, P4[4] = {2,4,3,1};
static const int S0[4][4] = {{1,0,3,2},{3,2,1,0},{0,2,1,3},{3,1,3,2}};
static const int S1[4][4] = {{0,1,2,3},{2,0,1,3},{3,0,1,0},{2,1,0,3}};
int perm(int v, const int *t, int n, int bits) {
    int i, r = 0;
    for (i = 0; i < n; i++) r = (r << 1) | ((v >> (bits - t[i])) & 1);
    return r;
}
int rot5(int v, int s) { return ((v << s) | (v >> (5 - s))) & 31; }
void keys(int key, int *k1, int *k2) {
    int p = perm(key, P10, 10, 10), l = rot5(p >> 5, 1), r = rot5(p & 31, 1);
    *k1 = perm((l << 5) | r, P8, 8, 10);
    l = rot5(l, 2); r = rot5(r, 2);
    *k2 = perm((l << 5) | r, P8, 8, 10);
}
int fk(int x, int k) {
    int t = perm(x & 15, EP, 8, 4) ^ k, a = t >> 4, b = t & 15;
    int s0 = S0[((a >> 2) & 2) | (a & 1)][(a >> 1) & 3];
    int s1 = S1[((b >> 2) & 2) | (b & 1)][(b >> 1) & 3];
    return x ^ (perm((s0 << 2) | s1, P4, 4, 4) << 4);
}
int sdes(int b, int key, int decrypt) {
    int k1, k2, x;
    keys(key, &k1, &k2);
    x = fk(perm(b, IP, 8, 8), decrypt ? k2 : k1);
    x = ((x << 4) | (x >> 4)) & 255;
    return perm(fk(x, decrypt ? k1 : k2), FPR, 8, 8);
}
void bits(int v) { int i; for (i = 7; i >= 0; i--) { putchar((v >> i) & 1 ? '1' : '0'); if (i == 4) putchar(' '); } }
void show(const char *t, const int *v, int n) {
    int i; printf("%s", t);
    for (i = 0; i < n; i++) { bits(v[i]); printf("  "); }
    printf("\n");
}
int main(void) {
    int p[3] = {0x01, 0x02, 0x04}, c[3], d[3], key = 0x1FD, ctr = 0, i;
    for (i = 0; i < 3; i++) c[i] = p[i] ^ sdes(ctr + i, key, 0);
    for (i = 0; i < 3; i++) d[i] = c[i] ^ sdes(ctr + i, key, 0);
    printf("S-DES in counter mode, key = 01111 11101, counter starts at 0000 0000\n\n");
    show("Plaintext : ", p, 3); show("Ciphertext: ", c, 3); show("Decrypted : ", d, 3);
    return 0;
}
