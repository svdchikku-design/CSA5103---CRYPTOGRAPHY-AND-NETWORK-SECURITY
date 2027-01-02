# Assignment 2 (CO2): Public-Key and Hybrid Cryptography for a Healthcare Network

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |
| Faculty | Karthikeyan C |
| Maximum marks | 50 |

**Scope.** A central hospital and remote clinics exchange records over public networks. The mathematical core (DES, 3DES, Blowfish, RC5, modes, number theory, RSA, OAEP, Diffie-Hellman, toy ECC) is written from scratch. Standard libraries are used for cross-checks, AES-GCM, production curves and post-quantum algorithms. All keys and data are test data. **This code must not protect real patient data.** Timings are from one machine.

## Q1: Symmetric cryptosystems and modes

### Structures and round operation

![Structures](Task01/outputs/structures.png)
![Feistel round](Task01/outputs/feistel.png)

- **DES:** initial permutation, 16 Feistel rounds, final permutation. Each round expands R to 48 bits, XORs a round key, applies 8 S-boxes and a permutation, then XORs with L.
- **3DES:** C = E_K3(D_K2(E_K1(P))). It triples the work and keeps the small 64-bit block.
- **Blowfish:** 16 Feistel rounds. F splits the word into 4 bytes and combines four key-dependent S-boxes with add and XOR. Key setup is expensive.
- **RC5-32/12/16:** A and B are added to subkeys; each round XORs one half with the other, rotates by a data-dependent amount and adds a subkey.

### Verification

![Verification](Task01/outputs/verification.png)

The DES and RC5 outputs match published test values.

### Block and stream ciphers

A block cipher transforms fixed-size blocks (stored records, file chunks). A stream cipher XORs data with a keystream byte by byte (live device telemetry). CFB, OFB and CTR turn a block cipher into a stream-like one.

### Modes

- **ECB:** C_i = E(P_i). **CBC:** C_i = E(P_i XOR C_(i-1)), C_0 = IV.
- **CFB:** C_i = P_i XOR E(C_(i-1)). **OFB:** O_i = E(O_(i-1)), C_i = P_i XOR O_i. **CTR:** C_i = P_i XOR E(counter + i).

![Modes](Task01/outputs/modes.png)
![ECB pattern leakage](Task01/outputs/ecb_pattern.png)

ECB maps equal blocks to equal blocks, so the form layout stays visible: only 3 distinct ciphertext blocks out of 4,608. Reusing a CTR nonce gives C1 XOR C2 = P1 XOR P2, and one known record reveals the other:

```
known  P1: DIAGNOSIS: TYPE 2 DIABETES MELLITUS.
recovered: DIAGNOSIS: ACUTE VIRAL HEPATITIS B..
```

### Operations and time

![Timing table](Task01/outputs/timing.png)
![Timing graph](Task01/outputs/timing_graph.png)

Blocks and rounds grow linearly with size. DES and 3DES are slow here mainly because bit permutations are costly in Python, so these times compare these implementations only.

### Ranking for the scenario

| Rank | Cipher | Reason |
|---|---|---|
| 1 | Blowfish | long keys, fast after setup; still a 64-bit block |
| 2 | RC5 | fast and small; parameters must be chosen well; 64-bit block here |
| 3 | 3DES | heavily studied but slow and withdrawn for new use |
| 4 | DES | 56-bit key can be brute forced |

All four are legacy choices. A 64-bit block starts to risk repeated blocks after large volumes of data, whatever the key length, so a large key space alone does not prove security. **Recommendation:** AES-256-GCM for records and files, or ChaCha20-Poly1305 on devices without AES hardware.

## Q2: Number theory and prime selection

**Derivations.** gcd(a,b) = gcd(b, a mod b). Extended Euclid finds x, y with ax + by = gcd(a,b); when the gcd is 1, x mod m is the inverse of a. For n = pq, phi(n) = (p-1)(q-1). We need gcd(e, phi) = 1 so that d = e^-1 mod phi exists. Then ed = 1 + k phi, and by Euler and the Chinese remainder theorem M^(ed) = M mod n.

```
MODPOW(b, e, m)
  r <- 1
  for each bit of e, most significant first
    r <- r*r mod m
    if bit = 1 then r <- r*b mod m
  return r
```

![Euclid trace](Task02/outputs/euclid_trace.png)
![Inverse comparison](Task02/outputs/inverse_compare.png)
![Exponentiation table](Task02/outputs/modexp_compare.png)
![Exponentiation graph](Task02/outputs/modexp.png)
![Primality](Task02/outputs/primality.png)

The Carmichael numbers 561, 1105 and 1729 pass Fermat for **every** coprime base. Miller-Rabin accepts only a small share of bases (2.5% to 12.4%), and each extra random base lowers the risk again (at most 1/4 per round). Fixed bases are dangerous: 25326001 passes bases 2, 3 and 5.

![Prime density](Task02/outputs/prime_density.png)
![Prime density graph](Task02/outputs/prime_density_graph.png)

Primes near N have density about 1/ln N, so about ln(N)/2 odd candidates are needed. The observed counts vary widely around this because only a few samples were taken at large sizes.

**Engineering decision.** Trial division is only a pre-filter for small factors. At 1024, 2048 and 3072-bit moduli use a sieve followed by many random-base Miller-Rabin rounds, Extended Euclid and square-and-multiply, preferably from a vetted library.

## Q3: RSA, weaknesses and padding

**Hand example.** p = 17, q = 23, n = 391, phi = 352, e = 3, d = 235 (3 x 235 = 705 = 2 x 352 + 1). For M = 42: C = 42^3 mod 391 = 189, and 189^235 mod 391 = 42.

### Predictions and results

![Predictions](Task03/outputs/predictions.png)

Correct decryption is **not** evidence of secure encryption. Textbook RSA is deterministic (a short token list can be guessed), multiplicative, and with e = 3 a small message falls to an ordinary cube root.

### Factoring weak moduli

![Factoring](Task03/outputs/factoring.png)

Once p and q are known, phi = (p-1)(q-1) and d = e^-1 mod phi. Fermat searches for n = a^2 - b^2 and succeeds at once when p and q are close. A 1024-bit modulus with neighbouring primes was factored in one step, so key length alone guarantees nothing. **Limits:** these are classroom demonstrations of weak key choices; they say nothing about factoring properly generated 2048-bit keys.

### OAEP padding

![OAEP](Task03/outputs/oaep.png)

OAEP mixes the message with a random seed through two mask functions before exponentiation. The same message then encrypts differently each time, the algebraic structure is hidden and altered ciphertexts are rejected. A vetted library decrypted the ciphertext from our OAEP code, which confirms the encoding.

## Q4: Diffie-Hellman, authentication and key management

**Derivation.** A = g^a mod p and B = g^b mod p are public. B^a = g^(ba) = g^(ab) = A^b mod p, so both sides get the same secret, while an observer must solve a discrete logarithm. Hand example: p = 23, g = 5, a = 6, b = 15 gives A = 8, B = 19, K = 2.

```
DH(p, g)
  A side: a <- random in [2, p-2]; send A = g^a mod p
  B side: b <- random in [2, p-2]; send B = g^b mod p
  A side: K = B^a mod p
  B side: K = A^b mod p
  both:   session key = KDF(K)
```

![DH sequence](Task04/outputs/dh_sequence.png)
![Growth table](Task04/outputs/growth.png)
![Growth graph](Task04/outputs/growth_graph.png)

Legitimate work grows with the number of bits. Brute force grows in proportion to p, and baby-step giant-step roughly with the square root of p, which is still exponential in the bit length.

### Man-in-the-middle and the fix

![MITM](Task04/outputs/mitm.png)
![Signed DH](Task04/outputs/signed_dh.png)

**Program output**

```
hand example p=23 g=5 a=6 b=15: A=8 B=19 K_a=2 K_b=2
larger toy p=16053604552863817439 g=11: A=3145727359626149196 B=602358299503327883 keys equal: True
[12, 3947, '0.0008', 3252, '0.1', 114, '0.0']
[16, 51599, '0.0011', 51267, '2.1', 452, '0.0']
[20, 1019399, '0.0013', 713130, '27.9', 1716, '0.1']
[24, 13983239, '0.0016', 7769431, '302.9', 5817, '0.5']
[28, 255130103, '0.0018', '-', '-', 26647, '2.2']
[32, 3835350227, '0.0032', '-', '-', 111210, '14.9']
[36, 63214505183, '0.0041', '-', '-', 382990, '61.6']
UNAUTHENTICATED: clinic A key 83f1486fd08382a5 = attacker key 83f1486fd08382a5
UNAUTHENTICATED: clinic B key 8266b73084f7e53a = attacker key 8266b73084f7e53a
A and B share a key: False
SIGNED: B verifies genuine A value: True
SIGNED: attacker substitutes value, keeps signature: False -> abort
SIGNED: attacker signs with own key: False -> abort
```

Signatures tie each public value to an identity. The attacker cannot alter a value or sign as the other clinic. This assumes certificates are validated.

### Key-management policy

![Policy](Task04/outputs/key_policy.png)

## Q5: ECC and public-key comparison

An elliptic curve over a finite field is the set of points with y^2 = x^3 + ax + b mod p plus a point at infinity. Point addition forms a group. The private key is an integer d and the public key is Q = dG. Recovering d from Q is the elliptic-curve discrete logarithm problem.

![Toy curve](Task05/outputs/toy_curve.png)

**Program output**

```
curve y^2 = x^3 + 2x + 14 mod 97: 101 points including infinity; base point G=(96, 60) of prime order n=101
dA=13 QA=(15, 11); dB=29 QB=(10, 8); shared A=(78, 95) B=(78, 95) equal=True
multiples of G: [(96, 60), (18, 16), (55, 85), (11, 94), (60, 42)]
point validation: (1,1) on curve? False
```

![Comparison](Task05/outputs/comparison.png)
![Key sizes](Task05/outputs/key_sizes.png)

ECC keys are small because the best general attack on a well-chosen curve takes about the square root of the group order, while factoring and finite-field logarithms have faster sub-exponential methods. So a 256-bit curve matches about RSA-3072. Implementations need secure randomness, approved curves, public-point validation and protected private keys.

**Recommendation for constrained devices.** The evidence from Q2 to Q4 shows that RSA key generation is expensive and that any key agreement needs authentication. NIST's transition page (last updated 30 December 2026, https://csrc.nist.gov/Projects/crypto-transitions) marks curves below 384 bits, including P-256, as deprecated now and disallowed after 2027. Therefore use **ECDH P-384 combined with ML-KEM-768**, with certificates. P-384 is still small (97 bytes) and fast here, and ML-KEM is fast but needs about 1.2 kB per key, which slow links must allow for.

## Q6: Signatures, hybrid encryption and quantum readiness

### Hash-then-sign

![Signature flow](Task06/outputs/signature_flow.png)

s = H(M)^d mod n. The receiver accepts if s^e mod n equals H(M). The from-scratch version shows the mathematics; the envelope below uses RSA-PSS.

![Signature comparison](Task06/outputs/signatures.png)

### Hybrid design

![Hybrid flow](Task06/outputs/hybrid_flow.png)

A fresh AES-256 key encrypts the file once with AES-GCM. RSA-OAEP wraps that key, and RSA-PSS signs the wrapped key, nonce and ciphertext.

![Tamper tests](Task06/outputs/tamper.png)
![Growth](Task06/outputs/growth.png)
![Operations](Task06/outputs/ops_graph.png)

Direct RSA needs one operation per 318-byte piece and expands data by about 21%. Hybrid needs two public-key operations and a fixed 796 bytes of overhead. Rows marked "not run" are computed counts.

### Quantum cryptography and readiness

Quantum key distribution (BB84) sends bits in randomly chosen bases. An eavesdropper who measures in the wrong basis disturbs the state, which raises the error rate to about 25% in intercept-resend.

![BB84](Task06/outputs/bb84.png)

QKD needs special hardware and an authenticated classical channel. It does **not** replace key storage, authentication, revocation or endpoint security. A large quantum computer running Shor's algorithm would break RSA, DH and ECC. Symmetric AES-256 remains a sound choice.

NIST's page gives these dates: RSA and P-384 class ECC deprecated after 2028 and planned to be generally disallowed after 2032. The replacements are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). Records must often stay secret for years, and traffic recorded now could be decrypted later, so hybrid key establishment should start early.

**Deployment decision:** AES-256-GCM for data, authenticated hybrid ECDH P-384 + ML-KEM-768 for session keys, certificate signatures moving to ML-DSA.

## Q7: Diagnose, redesign and validate

### A. Diagnosis

The baseline uses unauthenticated Diffie-Hellman and direct RSA on file blocks. It has three faults: public-key work grows with file size (315 operations for 100 kB), anyone can stand in the middle, and blocks carry no sender authentication or integrity.

### B. Objective

A fixed number of public-key operations per session whatever the file size, rejection of man-in-the-middle and tampering, and one identity key per site instead of pairwise secrets.

### C. Revised strategy

![Protocol](Task07/outputs/redesign_protocol.png)

Fresh ECDH P-384 and ML-KEM-768 secrets are combined through HKDF, so the session key stays safe if either one holds. ML-DSA-65 signatures authenticate both messages. AES-256-GCM protects the file. Fresh session secrets give forward secrecy. The new costs are a larger handshake and certificate management. In the code, a trusted public-key table stands in for a certificate authority.

### D. Quantum readiness

![Migration](Task07/outputs/migration.png)

RSA, DH and ECC are the exposed dependencies. Inventory them, make algorithms replaceable, deploy hybrid key establishment, then post-quantum certificates. QKD could supply keys on a special fibre link but cannot replace authentication or key management.

### E. Predict, implement and validate

![Prediction](Task07/outputs/prediction.png)
![Comparison](Task07/outputs/comparison.png)
![Key events](Task07/outputs/key_events.png)
![Key growth](Task07/outputs/key_growth.png)

**Program output**

```
redesign handshake ok; bytes on the wire: 9084
REDESIGN MITM: rejected at signature check ( InvalidSignature )
BASELINE MITM: attacker shares clinic key: True (nothing is checked)
[1000, 4, 1568, '4', 6, 10112, '3.3']
[100000, 315, 120992, '276', 6, 109112, '2.9']
[1000000, 3145, 1207712, 'not run', 6, 1009112, '3.2']
REDESIGN tampered file rejected: InvalidTag
BASELINE swap of an RSA block is accepted: DOSE 50 mg (anyone can encrypt with the public key)
2 sites: pairwise keys 1, identity key pairs 2
26 sites: pairwise keys 325, identity key pairs 26
50 sites: pairwise keys 1225, identity key pairs 50
100 sites: pairwise keys 4950, identity key pairs 100
500 sites: pairwise keys 124750, identity key pairs 500
```

The predictions held. One cost is clear: for a 1 kB file the redesign sends about 10.1 kB against 1.6 kB, because of post-quantum keys and signatures. The six operations counted on the clinic side are two key generations, one signature, one verification, one ECDH and one decapsulation.

### F. Defence and residual risks

The redesign meets the objective and keeps large-file transfer fast. Residual risks are a stolen endpoint or identity key, weak randomness, a wrongly issued certificate, implementation bugs, denial of service and migration mistakes. Mitigate with secure elements, revocation, logging, short certificate lifetimes and vetted libraries. Replay protection also needs a timestamp or session counter, which this prototype does not include.
