#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define B 8
/* append 0x80 (a 1 bit) then zero bytes up to a full block */
int pad(const unsigned char *in, int n, unsigned char *out) {
    int len = n;
    memcpy(out, in, n);
    out[len++] = 0x80;
    while (len % B) out[len++] = 0x00;
    return len;
}
int unpad(const unsigned char *buf, int len) {
    while (len > 0 && buf[len - 1] == 0x00) len--;
    return len - 1;
}
int main(void) {
    const char *msg[3] = {"HELLO", "ABCDEFGH", "Network security"};
    unsigned char out[64]; int i, j;
    for (i = 0; i < 3; i++) {
        int n = strlen(msg[i]), len = pad((const unsigned char *)msg[i], n, out);
        printf("Message \"%s\" (%d bytes) -> padded %d bytes\n  ", msg[i], n, len);
        for (j = 0; j < len; j++) printf("%02X ", out[j]);
        printf("\n  After removing padding: %.*s\n\n", unpad(out, len), out);
    }
    printf("Why pad even a complete block?\n");
    printf("The receiver always removes padding. Without a padding block, a message\n");
    printf("whose last bytes look like 1000...0 could not be told apart from padding.\n");
    printf("Always padding makes the removal unambiguous.\n");
    return 0;
}
