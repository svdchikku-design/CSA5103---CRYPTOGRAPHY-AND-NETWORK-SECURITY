#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef long long ll;
ll power(ll b, ll e, ll m) {
    ll r = 1; b %= m;
    while (e > 0) { if (e & 1) r = r * b % m; b = b * b % m; e >>= 1; }
    return r;
}
ll gcd(ll a, ll b) { return b ? gcd(b, a % b) : a; }
ll inverse(ll a, ll m) {                 /* extended Euclidean algorithm */
    ll t = 0, nt = 1, r = m, nr = a % m, q, x;
    while (nr) { q = r / nr; x = t - q * nt; t = nt; nt = x; x = r - q * nr; r = nr; nr = x; }
    return r != 1 ? -1 : (t < 0 ? t + m : t);
}
int main(void) {
    ll p = 1009, q = 1013, n = p * q, e = 17, table[26], c[50];
    const char *msg = "SECRET";
    int i, j, len = strlen(msg);
    for (i = 0; i < len; i++) c[i] = power(msg[i] - 'A', e, n);
    printf("n = %lld, e = %lld\nIntercepted blocks:", n, e);
    for (i = 0; i < len; i++) printf(" %lld", c[i]);
    for (j = 0; j < 26; j++) table[j] = power(j, e, n);   /* attacker uses public key */
    printf("\nAttacker encrypts all 26 letters and matches:\nRecovered: ");
    for (i = 0; i < len; i++)
        for (j = 0; j < 26; j++) if (table[j] == c[i]) putchar('A' + j);
    printf("\n\nNot secure, however large n is: only 26 possible blocks exist.\n");
    printf("Fix: use random padding such as OAEP and encrypt larger blocks.\n");
    return 0;
}
