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
    ll n = 3599, e = 31, m = 59 * 7, p, q, d, c;
    printf("Public key: e = %lld, n = %lld\n", e, n);
    printf("Someone reveals that plaintext block M = %lld shares a factor with n.\n\n", m);
    p = gcd(m, n);
    q = n / p; d = inverse(e, (p - 1) * (q - 1));
    printf("gcd(M, n) = %lld, so p = %lld and q = %lld\n", p, p, q);
    printf("Private key d = %lld\n", d);
    c = power(2024, e, n);
    printf("Another ciphertext C = %lld now decrypts to %lld\n", c, power(c, d, n));
    printf("\nYes, it helps completely: n is factored and RSA is broken.\n");
    return 0;
}
