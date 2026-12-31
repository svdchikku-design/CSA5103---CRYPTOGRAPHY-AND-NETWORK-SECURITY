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
    ll q = 353, a = 3, xa = 97, xb = 233;
    ll A = power(a, xa, q), B = power(a, xb, q);
    printf("Diffie-Hellman: q = %lld, a = %lld\n", q, a);
    printf("Alice sends %lld, Bob sends %lld\n", A, B);
    printf("Alice key = %lld, Bob key = %lld\n\n", power(B, xa, q), power(A, xb, q));
    A = power(xa, a, q); B = power(xb, a, q);
    printf("Variant: they send x^a mod q: Alice %lld, Bob %lld\n", A, B);
    printf("Possible agreed value K = A*B mod q = %lld\n", A * B % q);
    printf("(both can compute it, but so can Eve)\n\n");
    {
        ll ai = inverse(a, q - 1);
        printf("Eve computes a^-1 mod (q-1) = %lld\n", ai);
        printf("Recovered secrets: xA = %lld, xB = %lld\n", power(A, ai, q), power(B, ai, q));
    }
    printf("So the variant is broken and the secrets are found.\n");
    return 0;
}
