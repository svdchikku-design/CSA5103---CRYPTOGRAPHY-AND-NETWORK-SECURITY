#include <stdio.h>
#include <math.h>
int main(void) {
    double all = 0, unique = 0; int i;
    for (i = 2; i <= 25; i++) all += log2((double)i);
    for (i = 2; i <= 24; i++) unique += log2((double)i);
    printf("Total Playfair keys  = 25!  = about 2^%.1f\n", all);
    printf("Equivalent keys: rotating the rows (5) or columns (5) of the\n");
    printf("matrix gives the same encryption, so each key has 25 copies.\n");
    printf("(a) Effectively unique keys = 25!/25 = 24! = about 2^%.1f\n", unique);
    return 0;
}
