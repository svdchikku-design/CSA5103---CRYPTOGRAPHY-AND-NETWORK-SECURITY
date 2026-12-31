#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
/* The Gold-Bug cipher. Symbols that a console cannot show are typed as:
   dagger = +   double dagger = #   paragraph mark = =   long dash = -   */
int main(void) {
    const char *ct =
      "53##+305))6*;4826)4#.)4#);806*;48+8=60))85;1#(;:#*8+83(88)5*+;46(;88*96"
      "*?;8)*#(;485);5*+2:*#(;4956*2(5*-4)8=8*;4069285);)6+8)4##;1(#9;48081;8:8#1"
      ";48+85;4)485+528806*81(#9;48;(88;4(#?34;48)4#;161;:188;#?;";
    const char *sym = "8;4#+)*56(.01:?=-923";
    const char *let = "ETHODSNAIRPLFYUVCMBG";
    int count[256] = {0}, i, n = strlen(ct);
    for (i = 0; i < n; i++) count[(unsigned char)ct[i]]++;
    printf("Symbol frequencies (top 6):\n");
    for (i = 0; i < 6; i++) {
        int j, best = 0;
        for (j = 1; j < 256; j++) if (count[j] > count[best]) best = j;
        printf("  '%c' : %d\n", best, count[best]); count[best] = 0;
    }
    printf("\nStep 1: '8' is most common and often doubled, so 8 = E\n");
    printf("Step 2: ';48' repeats often, so ; = T and 4 = H (THE)\n");
    printf("Step 3: the other symbols follow from partial words\n\n");
    printf("Key:\n");
    for (i = 0; sym[i]; i++) printf("  %c=%c%s", sym[i], let[i], (i % 5 == 4) ? "\n" : "");
    printf("\nPlaintext:\n");
    for (i = 0; i < n; i++) {
        const char *p = strchr(sym, ct[i]);
        putchar(p ? let[p - sym] : ct[i]);
        if (i % 60 == 59) putchar('\n');
    }
    printf("\n");
    return 0;
}
