# Assignment 3 (CO3): Hashes, Signatures, X.509 and Kerberos

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |
| Faculty | Karthikeyan C |
| Maximum marks | 50 |

**Note on roles.** The assignment is set for a pair. This submission is by one student, who has done both the Student A and Student B parts.

**Scope.** Toy constructions and small parameters are for study only. All keys, names and data are test data. Timings are from one machine.

## Q1: What makes a hash function trustworthy?

### Part A: Properties, avalanche and fixed length

| Property | Attack scenario if it fails |
|---|---|
| Pre-image resistance | given a stored password hash, find an input that produces it |
| Second pre-image resistance | given a signed prescription, make a different one with the same digest |
| Collision resistance | prepare two contracts with one digest and swap them after signing |
| Avalanche effect | small edits give related digests, which leaks structure and aids forgery |

**Expected change in an ideal hash.** Each of the n output bits flips with probability 1/2, independently, so the number changed is Binomial(n, 1/2): mean n/2 = 128 and standard deviation sqrt(n)/2 = 8 for n = 256.

**Why the XOR-fold fails.** Output bit j is the XOR of input bits in the same position of every fourth byte. Flipping one input bit flips exactly one output bit. A second pre-image needs no search: appending zero bytes or swapping 4-byte groups leaves the digest unchanged.

**Why fixed-length digests must collide.** There are only 2^n digests but unlimited messages, so by the pigeonhole principle some digest has more than one message.

**Experiment design.** For sizes of 8, 64, 1,024 and 8,192 bytes, 2,000 trials each flip one random bit and count the changed output bits. Prediction: 128 for SHA-256, 1 for the toy hash.

![Avalanche table](Task01/outputs/avalanche.png)
![Avalanche histogram](Task01/outputs/avalanche_hist.png)

Observed means are within 0.31 of 128 and the spread is close to 8, as sampling predicts. The toy hash changed exactly 1 of 32 bits every time.

### Part B: Collision effort and the birthday bound

![Collision table](Task01/outputs/collisions.png)
![Birthday graph](Task01/outputs/birthday.png)

**Derivation.** After q random digests from N = 2^k values, the chance of no collision is about exp(-q(q-1)/2N). It reaches one half when q is about 1.18 sqrt(N), and the mean is about sqrt(pi N / 2) = 1.25 x 2^(k/2). Twenty runs per k follow this trend, with the large spread expected of single collision searches.

**Any collision or a specific target.** Any pair costs about 2^(k/2). Matching one given message costs about 2^k. So the digest needs twice as many bits as the wanted collision security: 256 bits for 128-bit security. MD5 (128 bits) and SHA-1 (160 bits) also have structural attacks far below these bounds, so they are retired from signatures.

## Q2: Hash, MAC and HMAC

**Construction.** The toy Merkle-Damgard hash splits the padded message into 16-byte blocks and updates a 64-bit chaining value. Padding is 0x80, zeros and the message length. The naive MAC is H(key || message).

![Length extension](Task02/outputs/length_extension.png)
![HMAC](Task02/outputs/hmac.png)
![Tamper tests](Task02/outputs/tamper.png)

**Program output**

```
plain hash: attacker replaces file and digest -> receiver accepts: True
LENGTH EXTENSION succeeded: key length 15 found by trial; forged tag aec5252e4a144152
forged message: b'file=firmware.bin&allow=read\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01X&allow=admin'
same extension against HMAC accepted: False
```

**Length extension.** The attacker needs the message, its tag, and the key length (here found by trying 1 to 32). The key itself is not needed. It works because the tag is the complete chaining state, so hashing can simply continue from it. An attacker who can replace both a file and its published digest defeats a plain hash in a simpler way: they recompute the digest.

**HMAC** = H((K' xor opad) || H((K' xor ipad) || m)). The outer hash takes the inner result as input, so the tag is not a state from which the message hash can be extended. Our construction with SHA-256 matches the library's HMAC, and it rejected every tamper scenario.

| Mechanism | Integrity | Authentication | Non-repudiation |
|---|---|---|---|
| Public hash beside the file | only if the digest arrives by a trusted path | none | none |
| Naive MAC | broken by extension | shared key, weak | none |
| HMAC | yes | yes, between key holders | none |

A MAC cannot give non-repudiation because the receiver holds the same key and could have made the tag.

**Joint design answer.** For downloads use a digital signature, keeping only the signing key secret. For internal messages use HMAC-SHA-256 or authenticated encryption, keeping the shared key secret. Residual risk: stolen keys, a compromised build machine and replayed old messages.

## Q3: Digital signatures

**Why hash first.** RSA works on numbers smaller than n, so hashing handles any length, is fast, and removes the algebraic structure an attacker could use on raw messages.

**RSA proof.** s = H(m)^d mod n. Then s^e = H(m)^(ed) = H(m)^(1 + k phi) = H(m) mod n, by Euler's theorem on each prime factor and the Chinese remainder theorem.

**DSA derivation.** r = (g^k mod p) mod q and s = k^-1 (H + x r) mod q. So k = s^-1 H + s^-1 r x mod q. With w = s^-1, u1 = H w and u2 = r w: g^u1 y^u2 = g^(w(H + x r)) = g^k. Therefore the verifier recovers r.

| Step | Security goal |
|---|---|
| Hashing | integrity: any change alters the digest |
| Signing with the private key | origin authentication |
| Public verification | a third party can check it, the basis of non-repudiation |

![Flow](Task03/outputs/sign_verify.png)
![Tests](Task03/outputs/tests.png)
![Nonce reuse](Task03/outputs/nonce_reuse.png)

**Program output**

```
DSA toy parameters p=255679525344130343003976053392285644791 q=264976344432313 g=43270231347652866792989876283729160838
  x=246990492695574 y=85878366863800418872901489547376969645
RSA s = 0x9e856d66b3a94b4578a0fd3d13d46d85...  s^e mod n equals H(m): True
DSA (r,s)=(6023148231290, 34809721186679) verifies: True
valid | accept | accept | accept
modified message | reject | reject | reject
modified signature | reject | reject | reject
wrong public key | reject | reject | reject
NONCE REUSE: r1==r2 True; recovered k=231908793832159 (true 231908793832159); recovered x=246990492695574 correct=True
attacker signs new message with stolen x, verifies: True
TEXTBOOK RSA forgery: sig(1234)*sig(5678) mod n is a valid signature of 7006652: True
with hash-then-sign the product does not verify for any chosen message: False
```

With a repeated k, s1 - s2 = k^-1 (H1 - H2), so k and then x = (s1 k - H1) / r follow. Textbook RSA is multiplicative, so two signatures give a third. The mathematics is correct in both cases; the use is unsafe.

**Joint conclusion.** A valid signature becomes non-repudiation only if the signer alone controlled the key, the certificate binding the identity was valid at signing time, the intent to sign is clear, and a trusted timestamp shows the signature was made before any revocation. The signer may claim the key was stolen, malware signed for them, the certificate was issued to an impostor, or the date was forged. Hardware keys, timestamp authorities and audit logs weaken these claims.

## Q4: X.509 chain validation

**Structure.** An X.509 v3 certificate holds the subject, issuer, serial number, validity period, public key, extensions (basic constraints, key usage, alternative names) and the issuer's signature.

![Hierarchy](Task04/outputs/hierarchy.png)
![Validation order](Task04/outputs/validation.png)

```
VALIDATE(chain, name, trusted_roots, crl)
  for each certificate c with issuer certificate p:
    require c.not_before <= now <= c.not_after      (stale or early use)
    require c.issuer = p.subject                    (wrong chain)
    require p is a CA, path length allows it        (end entity acting as CA)
    require p.key_usage allows certificate signing  (misuse of key)
    require VERIFY(p.public_key, c)                 (tampering, forgery)
  require the top certificate is in trusted_roots   (look-alike root)
  require name is in the leaf's alternative names   (wrong server)
  require leaf key usage allows signing
  require a fresh, signed CRL that omits the serial (revoked key)
  return ACCEPT, else REJECT with the failed step
```

The root is the starting point: its self-signature proves only that the holder of that key signed it. Trust in it comes from how it was installed. X.509 binds a name to a public key by a CA's signature; without that binding a valid signature only says that some unknown key signed.

![Results](Task04/outputs/cases.png)
![CRL size](Task04/outputs/crl_size.png)

| Factor | CRL | OCSP |
|---|---|---|
| Freshness | as of the last publication | per query, may be cached |
| Size | grows with revocations (390 kB at 10,000) | small (364-byte response here) |
| Privacy | CA does not learn what is checked | responder learns it, unless stapled |
| Availability | works from a cached copy | needs the responder or a stapled reply |

The revoked certificate was **accepted when the check was skipped**. A fail-open policy does the same whenever the status service is blocked, so an attacker only has to block it.

**Joint decision.** Damage is limited by path length and name constraints, keys in hardware security modules, short certificate lifetimes, certificate transparency monitoring and fast revocation. Without revocation it lasts until expiry. Shorten lifetimes, staple OCSP, fail closed for sensitive actions and rehearse CA replacement.

## Q5: Kerberos

![Message flow](Task05/outputs/kerberos_flow.png)

| Message | Encrypted with | Who can read it |
|---|---|---|
| AS reply (session key) | user's key from password | client |
| Ticket-granting ticket | TGS key | TGS |
| TGS reply | client-TGS session key | client |
| Service ticket | service key | service |
| Authenticators and service reply | session keys | the two parties |

The ticket-granting ticket lets the user get service tickets without using the long-term key again. The authenticator proves the sender holds the session key now; its timestamp and a replay cache stop reuse. Mutual authentication: only the real service can open the ticket, learn the session key and return time + 1.

![Results](Task05/outputs/tests.png)

**Evidence that replay is prevented:** the captured authenticator was rejected with the cache on, accepted with it off, and, still with the cache off, rejected once the skew window had passed. A timestamp alone is therefore not enough inside the window.

The password never crosses the network: both ends derive the same key from it and use it only to encrypt. The service learns the user's name and a session key, not the password. A stolen ticket is useless without its session key; with both, the attacker can act as the user until expiry. Without pre-authentication, the AS reply can be guessed offline, as the five-guess test shows, so require pre-authentication and strong passwords. If the KDC is down, existing tickets still work but nothing new can be issued.

## Q6: Advanced investigations

### Student A: collision to forgery

A **collision** attack may choose both messages (about 2^(k/2) work). A **second pre-image** attack must match a given message (about 2^k).

![Attack](Task06/outputs/collision_forgery.png)

**Program output**

```
collision after 208442 hashes (0.21s), digest 7a2eb80f
  signed : Purchase order: 10 infusion pumps at Rs 40000 each. Ref 00104221
  forged : Purchase order: 900 infusion pumps at Rs 95000 each. Ref 00016605
signature over benign document verifies: True | SAME signature verifies on malicious document: True
with full SHA-256 the same signature verifies on the second document: False

```

Both documents had to be prepared **before** signing, because the victim's document is one of the colliding pair. A 2008 MD5 collision produced a rogue CA certificate, and the Flame malware (2012) used an MD5 collision to forge code-signing trust. SHA-1 collisions were shown in 2017. A CA signs a digest of the certificate, so a colliding certificate inherits the signature.

**Hash policy:** sign with SHA-256 for general use and SHA-384 for long-lived roots and firmware; never create signatures with MD5 or SHA-1; keep algorithms replaceable.

**Student B's short explanation:** the signature covers only the digest. If two messages share it, no strength of RSA or DSA can tell them apart.

### ElGamal signatures

Keys: prime p, generator g, private x, public y = g^x. Sign: fresh k coprime to p-1, r = g^k, s = (H - x r) k^-1 mod (p-1). Verify: 0 < r < p and g^H = y^r r^s. Correctness: H = x r + k s, so g^H = (g^x)^r (g^k)^s. A repeated or guessable k reveals x.

### Schnorr protocol

![Schnorr](Task06/outputs/schnorr.png)

Commit R = G^k, receive challenge e, respond s = k + e x mod q. Check: G^s = G^(k + e x) = R Y^e. The challenge must be unpredictable, or a forger can choose s first and compute a matching R. Two responses with the same k give x = (s1 - s2)/(e1 - e2). The signature form uses e = H(R || m).

**Program output**

```
collision after 208442 hashes (0.21s), digest 7a2eb80f
  signed : Purchase order: 10 infusion pumps at Rs 40000 each. Ref 00104221
  forged : Purchase order: 900 infusion pumps at Rs 95000 each. Ref 00016605
signature over benign document verifies: True | SAME signature verifies on malicious document: True
with full SHA-256 the same signature verifies on the second document: False

ElGamal p=15226953474474483143 g=5 x=1957366353752222153 y=12810858076943253201
  (r,s)=(3532004012043232873, 12522558099840881898)
  left  g^H(m) = 11353218666674180569
  right y^r r^s = 11353218666674180569
  valid: True | altered message: False | altered signature: False
  repeated k: private key recovered: True

Schnorr q=7613476737237241571 G=25 x=6606043117127540729 Y=11373361015835068004
  commitment R=10685890857592428834
  challenge e=851079969071332934
  response s=4689161303831997583
  G^s=5916942320564912811
  R*Y^e=5916942320564912811
  valid: True | altered message: False | altered response: False
  repeated k: x = (s1-s2)/(e1-e2) recovers the key: True
  if the challenge is predictable, a forger builds (R,s) without x and passes that challenge: True
```

### Signature comparison

| Scheme | Key material | Signing randomness | Verification | Forgery resistance rests on |
|---|---|---|---|---|
| RSA | n = pq, e, d | salt (PSS) | s^e mod n | factoring, padding |
| DSA/DSS | p, q, g, x, y | secret k essential | recompute r | discrete log, hash |
| ECDSA | curve, d, Q | secret k essential | recompute point | elliptic-curve discrete log |
| ElGamal | p, g, x, y | k coprime to p-1 | g^H = y^r r^s | discrete log, hash |
| Schnorr | group, x, Y | secret k essential | G^s = R Y^e | discrete log, hash as random |

All support non-repudiation only if one party alone holds the private key. FIPS 186-5 no longer approves DSA for creating new signatures. All five fall to a large quantum computer.

### Student B: Kerberos versus X.509

| Aspect | Kerberos | X.509 / PKI |
|---|---|---|
| Key type | shared symmetric | public and private |
| Trusted third party | KDC | certificate authority |
| Online need | KDC for new tickets | verification can be offline |
| Scalability | one domain, cross-realm trust for more | across organisations |
| Revocation | disable account, ticket expires | CRL or OCSP |
| Typical use | campus or office sign-on | web, email, code signing |
| Non-repudiation | no | possible |

![Key relationships](Task06/outputs/keys.png)
![Key growth](Task06/outputs/key_growth.png)

The KDC is a single point of failure and holds every key, so replicate and protect it. In X.509 any trusted root that misbehaves can vouch for a false name. Use **Kerberos for campus single sign-on** and **PKI signatures for legally binding contracts**.

**Student A's short explanation:** the service shares the ticket's key, so it could have produced the same messages itself. A third party cannot tell who did.

## Q7: Secure firmware updates for infusion pumps

### Stage 1: Two design proposals

These are two alternative designs prepared before comparison. Because one student did both roles, they are not the independent work of two people.

| Item | Proposal A (public key) | Proposal B (symmetric) |
|---|---|---|
| Goals | integrity, origin, non-repudiation | integrity, origin, controlled sessions |
| Primitives | SHA-384, ECDSA, X.509 certificate | HMAC per pump, Kerberos-style tickets |
| Manufacturer holds | signing key in HSM | a database of pump keys |
| Pump holds | root public key, version counter | its own secret key |
| Flow | sign once, copy anywhere, verify on pump | MAC per pump, online ticket, verify |

### Stage 2: Comparison

- **Agree:** hash the image, check the version, fail safely.
- **Differ:** A works offline and needs one signature per release; B is cheap to verify but needs per-pump work and gives no non-repudiation.
- **Missing from both:** clock errors and revocation order; A also lacked post-quantum protection.
- **Kept:** A's signature and certificate, B's fresh challenge for the server session. Added: monotonic version counter, time floor, numbered revocation list and a second ML-DSA signature.

### Stage 3: Final design

**Threat model:** the attacker can read, change, replay and drop network or USB traffic, run a fake server, use a stolen old key and reset a pump's clock. They cannot extract the offline root key or modify the pump's protected boot code.

| Goal | Mechanism |
|---|---|
| Integrity | SHA-384 of the image inside a signed manifest |
| Origin | release key certified by the offline root |
| Non-repudiation | both signatures, HSM control and release logs |
| Anti-rollback | version must exceed the protected counter |
| Pump-to-server authentication | pump certificate and a signed fresh nonce |

**Key management:** root key offline and split among officers; its public keys are built into the pump. Release keys live in an HSM, are rotated yearly and certified by the root. Revocation lists are signed by the root and numbered, so an old list cannot replace a new one. In the prototype the release certificate is a small root-signed record rather than full X.509.

![Update flow](Task07/outputs/update_flow.png)
![Verification logic](Task07/outputs/verify_logic.png)

**Offline pump or wrong clock:** verification uses only stored keys. The pump never trusts a time earlier than the last accepted build time. A clock far in the future causes refusal, and the pump keeps its current firmware. An offline pump cannot learn of a new revocation until a list reaches it, so lists travel with every update.

```
SIGN_RELEASE(image, version, model)
  manifest <- (model, version, size, SHA384(image), build_date, key_id)
  sig1 <- ECDSA_P384_SIGN(release_key1, manifest)
  sig2 <- MLDSA65_SIGN(release_key2, manifest)
  return (image, manifest, sig1, sig2, release_certificate)

VERIFY_UPDATE(package, clock)
  require both root signatures on release_certificate
  now <- max(clock, time_floor)
  require key_id not revoked and now within certificate validity
  require both release signatures on manifest
  require manifest.model = my model
  require manifest.version > installed_version
  require size and SHA384(image) match the manifest
  install; installed_version <- manifest.version
  time_floor <- max(time_floor, manifest.build_date)
  on any failure: keep the old firmware and log the reason
```

### Stage 4: Validation

**Student A: security argument.** Changing the image needs a second pre-image on SHA-384 (about 2^384); a malicious pair prepared in advance needs a collision (about 2^192). The 32-bit collisions of Q1 took tens of thousands of hashes, but the cost doubles for every two extra bits. Forging needs both ECDSA P-384 (about 2^192 classical work, broken by a large quantum computer) and ML-DSA-65 (NIST category 3), or theft of the release keys. Residual risks: stolen keys, a poisoned build pipeline, flaws in pump code and a bypassed counter.

**Student B: experiment.**

![Results](Task07/outputs/results.png)

**Program output**

```
valid update v6        baseline=ACCEPT         design=ACCEPT and install (sig checks 4, hashes 1, 3.5 ms)
modified image         baseline=ACCEPT         design=REJECT image does not match manifest (sig checks 4, hashes 1, 3.5 ms)
modified signature     baseline=not applicable design=REJECT manifest signature invalid (sig checks 2, hashes 0, 1.0 ms)
replayed older v4      baseline=ACCEPT         design=REJECT rollback or same version (sig checks 4, hashes 0, 1.0 ms)
expired certificate    baseline=ACCEPT         design=REJECT certificate outside validity (sig checks 2, hashes 0, 0.5 ms)
revoked key            baseline=ACCEPT         design=REJECT signing key revoked (sig checks 2, hashes 0, 0.5 ms)
attacker's own key     baseline=ACCEPT         design=REJECT release certificate not signed by root (sig checks 0, hashes 0, 0.4 ms)
wrong device model     baseline=ACCEPT         design=REJECT wrong device model (sig checks 4, hashes 0, 1.0 ms)
clock reset to 2000    baseline=not applicable design=ACCEPT and install (sig checks 4, hashes 1, 3.5 ms)
clock far in future    baseline=not applicable design=REJECT certificate outside validity (sig checks 2, hashes 0, 0.5 ms)
old revocation list replayed is ignored: True | still revoked: REJECT signing key revoked
added metadata bytes: 9285
pump authentication: ACCEPT | replayed answer to a new nonce: REJECT
```

The bare SHA-256 baseline accepts whatever matches the published digest, including an attacker's file, an old version and a revoked release. A full verification costs four signature checks and one image hash and adds about 9.3 kB of metadata.

### Stage 5: Cross-defence

**Student A, on the evidence:** each attack in the test set was rejected at the step designed for it, while the valid update installed. Tests show the listed cases only and do not prove the absence of other flaws.

**Student B, on the argument:** the root certificate gives trust in the release key, the signatures give origin and integrity of the manifest, the hash extends integrity to the image, the counter stops rollback and the nonce stops replayed server logins.

### Stage 6: Joint evaluation

- **Guarantees:** integrity from hash and signatures; authentication from the certificate chain; non-repudiation from the signatures plus key custody and logs.
- **Costs:** larger metadata, certificate storage, HSM and key ceremonies.
- **Can still fail:** key or root compromise, faulty implementation, a bad clock blocking valid updates, or undelivered revocations.
- **Simpler choice:** HMAC suits a small set of online devices with one owner where third-party proof is not needed; Kerberos suits logins inside the hospital, not offline firmware.
- **Later change:** NIST plans to deprecate P-384 class signatures after 2028, so the ML-DSA signature should become the main one (https://csrc.nist.gov/Projects/crypto-transitions).
