# CSA5103 Cryptography and Network Security

Assignment 2 (CO2), Q1: Symmetric Cryptosystem Selection and Modes of Operation (7 Marks)

Name: Saai Vardhan D | Register No: 192525205

All records and keys are student-created test data.

## 1. Algorithms

|  | DES | 3DES | Blowfish | RC5 |
|---|---|---|---|---|
| Structure | Feistel | DES x3 (EDE) | Feistel | Feistel-like (ARX) |
| Block (bits) | 64 | 64 | 64 | 32, 64 or 128 |
| Key (bits) | 56 (+8 parity) | 112 or 168 | 32 to 448 | 0 to 2040 |
| Rounds | 16 | 48 | 16 | 0 to 255 |
| Round operation | Expand, XOR key, S-box, permute | DES rounds | XOR subkey, key-dependent S-boxes | XOR, add, data-dependent rotate |
| Status | Broken by brute force | Disallowed for new encryption (NIST, after 2023) | No practical full-round break; 64-bit block | Sound with enough rounds |

### DES

DES derives 16 round keys of 48 bits using PC-1, left shifts and PC-2. Each round expands the right half, XORs the key, passes it through eight S-boxes (the only non-linear step) and permutes it. Decryption uses the keys in reverse order.

![DES structure](Task01/outputs/des.png)

### 3DES

3DES applies encrypt, decrypt, encrypt. With K1 = K2 = K3 it behaves as DES. Meet-in-the-middle attacks limit three-key 3DES to about 112 bits, not 168.

![3DES structure](Task01/outputs/tdes.png)

### Blowfish

Blowfish has 18 subkeys and four 256-entry S-boxes built from the digits of pi and the key. F(x) = ((S1[a] + S2[b]) XOR S3[c]) + S4[d]. Key setup needs 521 block encryptions, so frequent key changes are costly.

![Blowfish structure](Task01/outputs/blowfish.png)

### RC5

RC5-w/r/b has word size w, r rounds and b key bytes. The rotation amount depends on the data. RC5-32/12 is open to differential attack (about 2^44 chosen plaintexts), so this work uses RC5-32/20/16.

![RC5 structure](Task01/outputs/rc5.png)

## 2. Implementation and verification

All four algorithms were written in pure Python. DES, Blowfish and RC5-32/12/16 passed published known-answer tests; 3DES reuses the tested DES. Each cipher decrypted the test record correctly in all five modes.

| Cipher | First 16 ciphertext bytes (CBC) | Round trip |
|---|---|---|
| DES | 6617f618aa3845ce0e3aaf76d079cfb1 | PASS |
| 3DES | 7f31761e9b6c85f1c084c6457cba5681 | PASS |
| Blowfish | 20e1cd085b3e7c0c20e52f865eb146de | PASS |
| RC5 | 51846fee20c80e32c75e808be84fec13 | PASS |

## 3. Block and stream ciphers

|  | Block cipher | Stream cipher |
|---|---|---|
| Works on | Fixed-size blocks with a mode | Bits or bytes XORed with a keystream |
| Padding | Needed in ECB and CBC | Not needed |
| Examples | AES, Blowfish, RC5 | ChaCha20; a block cipher in CTR or OFB |
| Use here | Stored records and large files | Live device data and low-resource links |

## 4. Modes of operation

| Mode | Encryption | IV / nonce | Pattern leak | Parallel enc / dec |
|---|---|---|---|---|
| ECB | C = E(P) | None | Yes | Yes / Yes |
| CBC | C = E(P XOR C prev) | Unpredictable IV | No | No / Yes |
| CFB | C = P XOR E(C prev) | Unique, unpredictable IV | No | No / Yes |
| OFB | O = E(O prev), C = P XOR O | Never reuse | No | No / No |
| CTR | C = P XOR E(nonce + i) | Never reuse | No | Yes / Yes |

Error propagation, measured by flipping one bit in ciphertext block 3:

| Mode | Wrong bytes | Wrong bits | Blocks damaged |
|---|---|---|---|
| ECB | 8 | 37 | 3 |
| CBC | 9 | 32 | 3, 4 |
| CFB | 9 | 33 | 3, 4 |
| OFB | 1 | 1 | 3 |
| CTR | 1 | 1 | 3 |

CBC damages one whole block and one bit of the next. Full-block CFB damages one bit of the current block and the whole next block. OFB and CTR flip only the same bit, so an attacker can alter data precisely. None of these modes provides integrity; a MAC or authenticated mode is needed.

## 5. ECB pattern leakage

![Same record image under ECB and CBC (RC5)](Task01/outputs/ecb.png)

The image has 9216 blocks but only 147 distinct ones. ECB output also had 147 distinct blocks, so every repetition survived and the text stays readable. CBC gave 9216 distinct blocks.

## 6. IV and nonce reuse

Two records were encrypted with CTR using the same nonce. C1 XOR C2 equals P1 XOR P2, so the key cancels. An attacker who knows record 1:
"Patient A: HIV test result NEGATIVE "
recovers record 2 without the key:
"Patient B: blood group O+, bill 4200"

With a fixed CBC IV, two records starting with the same header gave the same first 16 bytes:
740c041a1e02d46344bbd2c164749e8c
740c041a1e02d46344bbd2c164749e8c
This reveals that the records begin identically.

## 7. Operation count and execution time

| Cipher (64 KB = 8,192 blocks) | Rounds per block | S-box lookups or rotations per block | Total for 64 KB |
|---|---|---|---|
| DES | 16 | 128 lookups | 1,048,576 |
| 3DES | 48 | 384 lookups | 3,145,728 |
| Blowfish | 16 | 64 lookups | 524,288 |
| RC5-32/20 | 20 | 40 rotations | 327,680 |

Measured time and key setup:

| Cipher | 1 KB (ms) | 4 KB | 16 KB | 64 KB | Key setup (ms) |
|---|---|---|---|---|---|
| DES | 16.5 | 61.7 | 251.9 | 1014.9 | 0.14 |
| 3DES | 48.5 | 194.0 | 770.6 | 3109.2 | 0.39 |
| Blowfish | 1.0 | 3.8 | 16.3 | 64.1 | 4.29 |
| RC5 | 1.5 | 5.7 | 24.0 | 108.1 | 0.08 |

![Encryption time in CTR mode](Task01/outputs/timing.png)

Time grows roughly linearly with size. The counts are different kinds of operation, so compare them within similar ciphers. DES is slow here partly because Python performs its bit permutations one bit at a time; DES was designed for hardware. Times will differ on other machines and do not represent optimised libraries.

## 8. Evaluation and recommendation

| Rank | Cipher | Reason |
|---|---|---|
| 1 | RC5 (20 rounds) | Small code and memory, fast key setup, can use a 128-bit block (w = 64) |
| 2 | Blowfish | Fastest here, but 4 KB of S-boxes, slow key setup and only a 64-bit block |
| 3 | 3DES | Legacy: slow, 64-bit block, disallowed for new encryption |
| 4 | DES | 56-bit key can be brute-forced; do not use |

Legacy limitation: with a 64-bit block, collisions become likely near 2^32 blocks (about 32 GB under one key), as shown by the Sweet32 attack. A longer key does not fix this, so key size alone is not proof of security.

- Stored records and large files: a block cipher with a 128-bit block in CTR with a unique nonce, plus HMAC. Among the four studied, this means RC5-64. The timings above are for the 32-bit-word version.
- Live data from constrained devices: a stream construction such as ChaCha20-Poly1305.
- Production system: prefer AES-GCM or ChaCha20-Poly1305 over all four.
- Never use ECB; never repeat a key and nonce pair; rotate session keys.
