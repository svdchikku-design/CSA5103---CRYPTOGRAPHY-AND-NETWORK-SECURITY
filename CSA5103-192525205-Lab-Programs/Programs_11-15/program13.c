#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
int inverse(int a) {
    int i; a = (a % 26 + 26) % 26;
    for (i = 1; i < 26; i++) if (a * i % 26 == 1) return i;
    return 0;
}
int main(void) {
    int K[2][2] = {{9, 4}, {5, 7}};            /* secret key, unknown to attacker */
    const char *plain = "HELPMEPLEASE";
    char cipher[50]; int n = strlen(plain), i, j;
    for (i = 0; i < n; i += 2) {
        int a = plain[i]-'A', b = plain[i+1]-'A';
        cipher[i]   = (K[0][0]*a + K[0][1]*b) % 26 + 'A';
        cipher[i+1] = (K[1][0]*a + K[1][1]*b) % 26 + 'A';
    }
    cipher[n] = 0;
    printf("Known plaintext : %s\nKnown ciphertext: %s\n", plain, cipher);
    for (i = 0; i < n; i += 2)
        for (j = i + 2; j < n; j += 2) {
            int a = plain[i]-'A', b = plain[j]-'A', c = plain[i+1]-'A', d = plain[j+1]-'A';
            int e = cipher[i]-'A', f = cipher[j]-'A', g = cipher[i+1]-'A', h = cipher[j+1]-'A';
            int di = inverse(a*d - b*c);
            if (!di) continue;                   /* P matrix not invertible */
            int ia = di*d % 26, ib = di*(26-b) % 26, ic = di*(26-c) % 26, id = di*a % 26;
            printf("Using blocks %d and %d:  K = C x P^-1 (mod 26)\n", i/2+1, j/2+1);
            printf("Recovered key: [%d %d; %d %d]\n",
                   (e*ia+f*ic)%26, (e*ib+f*id)%26, (g*ia+h*ic)%26, (g*ib+h*id)%26);
            printf("\nChosen plaintext attack: encrypting BA gives column 1 and\n");
            printf("AB gives column 2 of K directly: BA -> %c%c, AB -> %c%c\n",
                   K[0][0]+'A', K[1][0]+'A', K[0][1]+'A', K[1][1]+'A');
            return 0;
        }
    printf("More plaintext pairs are needed\n");
    return 0;
}
