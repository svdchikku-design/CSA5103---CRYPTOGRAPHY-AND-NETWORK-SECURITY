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
    ll e = 31, n = 3599, p, q, phi, d, m = 1234, c;
    for (p = 2; n % p; p++) ;
    q = n / p; phi = (p - 1) * (q - 1); d = inverse(e, phi);
    printf("Public key: e = %lld, n = %lld\n", e, n);
    printf("Trial division: p = %lld, q = %lld\n", p, q);
    printf("phi(n) = %lld\nPrivate key d = e^-1 mod phi(n) = %lld\n", phi, d);
    c = power(m, e, n);
    printf("\nCheck: M = %lld, C = %lld, decrypted = %lld\n", m, c, power(c, d, n));
    return 0;
}
