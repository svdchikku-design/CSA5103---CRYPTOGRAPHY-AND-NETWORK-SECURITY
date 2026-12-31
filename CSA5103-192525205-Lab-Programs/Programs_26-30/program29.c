#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef unsigned long long u64;
int zeroCapacity(u64 A[25]) {
    int i, z = 0;
    for (i = 16; i < 25; i++) if (!A[i]) z++;     /* lanes 16-24 are the capacity */
    return z;
}
void theta(u64 A[25]) {
    u64 C[5], D[5]; int x, y;
    for (x = 0; x < 5; x++) C[x] = A[x] ^ A[x+5] ^ A[x+10] ^ A[x+15] ^ A[x+20];
    for (x = 0; x < 5; x++) {
        u64 r = C[(x + 1) % 5];
        D[x] = C[(x + 4) % 5] ^ ((r << 1) | (r >> 63));
    }
    for (y = 0; y < 25; y += 5) for (x = 0; x < 5; x++) A[x + y] ^= D[x];
}
int main(void) {
    u64 A[25] = {0}; int i;
    for (i = 0; i < 16; i++) A[i] = 0x0123456789ABCDEFULL * (2 * i + 3);  /* P0, 1024 bits */
    printf("State: 25 lanes x 64 bits = 1600 bits\n");
    printf("Rate = 1024 bits (16 lanes), capacity = 576 bits (9 lanes)\n\n");
    printf("After absorbing P0, zero capacity lanes: %d\n", zeroCapacity(A));
    theta(A);
    printf("After theta of round 1, zero capacity lanes: %d\n\n", zeroCapacity(A));
    for (i = 16; i < 25; i++) printf("Lane[%d,%d] = %016llX\n", i % 5, i / 5, A[i]);
    printf("\nIgnoring the permutation steps, all capacity lanes become non-zero\n");
    printf("in the first round of the first block.\n");
    return 0;
}
