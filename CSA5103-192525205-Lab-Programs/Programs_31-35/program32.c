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
#include <time.h>
ll hash(const char *s) { ll h = 0; while (*s) h = (h * 31 + *s++) % 101; return h; }
int main(void) {
    ll p = 607, q = 101, g = power(2, (p - 1) / q, p), x = 57, y = power(g, x, p);
    const char *msg = "Pay 500 to Bob";
    ll h = hash(msg), prevK = 0;
    int i;
    srand((unsigned)time(NULL));
    printf("DSA: p = %lld, q = %lld, g = %lld, public y = %lld\n", p, q, g, y);
    printf("Message: %s  (toy hash = %lld)\n\n", msg, h);
    for (i = 1; i <= 2; i++) {
        ll k, r, s, w, v;
        do {
            k = 1 + rand() % (q - 1);
            r = power(g, k, p) % q;
            s = inverse(k, q) * (h + x * r) % q;
        } while (k == prevK || r == 0 || s == 0);
        prevK = k;
        w = inverse(s, q);
        v = power(g, h * w % q, p) * power(y, r * w % q, p) % p % q;
        printf("Signature %d: k = %2lld, (r, s) = (%lld, %lld)  %s\n", i, k, r, s, v == r ? "verified" : "rejected");
    }
    {
        ll n = 3599, d = 3031;
        printf("\nRSA signature of the same hash, twice: %lld and %lld\n", power(h, d, n), power(h, d, n));
    }
    printf("\nImplication: DSA hides whether two messages are the same, but needs a\n");
    printf("fresh secret k each time; a repeated or leaked k reveals the private key.\n");
    return 0;
}
