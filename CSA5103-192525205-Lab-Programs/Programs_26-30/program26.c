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
    ll n = 3599, e = 31, d = 3031, k = e * d - 1, t = k, g, p = 0;
    int s = 0, i;
    while (t % 2 == 0) { t /= 2; s++; }
    for (g = 2; !p && g < 100; g++) {
        ll x = power(g, t, n);
        for (i = 0; i < s; i++) {
            ll y = x * x % n;
            if (y == 1 && x != 1 && x != n - 1) { p = gcd(x - 1, n); break; }
            x = y;
        }
    }
    if (!p) return 1;
    printf("Leaked key pair: e = %lld, d = %lld, n = %lld\n", e, d, n);
    printf("From e*d - 1 = %lld the modulus is factored: %lld x %lld\n\n", k, p, n / p);
    {
        ll newE = 37, newD = inverse(newE, (p - 1) * (n / p - 1));
        printf("Bob publishes new e = %lld with the same n.\n", newE);
        printf("Attacker computes the new private key d = %lld\n", newD);
    }
    printf("\nNot safe: Bob must generate a new modulus n.\n");
    return 0;
}
