# Assignment 4, Part I (CO4): Algorithmic Design Through Pseudocode

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |
| Faculty | Karthikeyan C |
| Maximum marks | 50 |

**Method.** Each task moves from requirement and threat to design rule, pseudocode, hand trace and attack. No program code, compiler or security tool was used to solve the tasks. Cryptographic primitives are abstract operations.

**Pseudocode conventions.** ALGORITHM, INPUT, OUTPUT, BEGIN, END; IF ... END IF; FOR ... END FOR; RETURN; a left arrow for assignment; // for comments.

## Task 1: Security design review

### 1.1 Diagnosis of the proposed pseudocode

| No. | Deficiency | Why a secure system cannot be built from it |
|---|---|---|
| 1 | No inputs or outputs are declared | nobody knows whose keys or certificates are needed |
| 2 | "The key" is ambiguous | encryption needs the recipient's public key; signing needs the sender's private key |
| 3 | No session key | public-key encryption of a whole message is slow and size-limited |
| 4 | "Sign it" does not say what is signed | signing the ciphertext or the raw message gives different guarantees; a hash and header must be fixed |
| 5 | Order is encrypt then sign | a signature on ciphertext can be stripped and replaced by another signer's |
| 6 | No certificate checks | an expired, revoked or attacker's key would be used |
| 7 | No receiver procedure | nobody verifies anything, so the signature protects nothing |
| 8 | No failure handling | a bad signature or key may be silently ignored |
| 9 | Returns only "done" | the sender cannot tell whether sending failed or which message was sent |
| 10 | No replay protection | an old genuine email can be delivered again |

### 1.2 Repaired design

```
ALGORITHM SendSecureEmail(M, SenderEmail, SenderSignKey, SenderCert, RecipientEmail, RecipientCert, TrustedRoots, Now)
INPUT:  message, sender identity and private signing key, both certificates
OUTPUT: (SENT, MessageID) or (FAIL, reason)
BEGIN
  IF M is empty OR SenderSignKey is unavailable THEN RETURN (FAIL, "missing input") END IF
  status ← ValidateCertificate(RecipientCert, RecipientEmail, "keyEncipherment", TrustedRoots, Now)
  IF status ≠ VALID THEN RETURN (FAIL, "recipient certificate: " + status) END IF
  status ← ValidateCertificate(SenderCert, SenderEmail, "digitalSignature", TrustedRoots, Now)
  IF status ≠ VALID THEN RETURN (FAIL, "own certificate: " + status) END IF
  MessageID ← UniqueIdentifier()
  header ← (SenderEmail, RecipientEmail, MessageID, Now)
  signature ← SIGN(SenderSignKey, HASH(header || M))
  Ks ← RANDOM_KEY(256)
  nonce ← RANDOM_KEY(96)
  C ← SYM_ENCRYPT(Ks, header || M || signature) with nonce, authenticated
  EK ← PK_ENCRYPT(RecipientCert.publicKey, Ks)
  ERASE Ks
  result ← TransmitEmail(RecipientEmail, ENCODE(EK, nonce, C, SenderCert))
  IF result ≠ ACCEPTED_BY_SERVER THEN RETURN (FAIL, "transport error") END IF
  RETURN (SENT, MessageID)
END

ALGORITHM ReceiveSecureEmail(Package, MyEmail, MyPrivateKey, ExpectedSender, TrustedRoots, SeenIDs, Now)
OUTPUT: (ACCEPT, message, signer) or (REJECT, reason)
BEGIN
  (EK, nonce, C, SenderCert) ← DECODE(Package)
  IF decoding fails THEN RETURN (REJECT, "malformed") END IF
  Ks ← PK_DECRYPT(MyPrivateKey, EK)
  IF Ks = FAILURE THEN RETURN (REJECT, "cannot decrypt") END IF
  P ← SYM_DECRYPT(Ks, C) with nonce, authenticated
  ERASE Ks
  IF P = FAILURE THEN RETURN (REJECT, "cannot decrypt") END IF
  (header, M, signature) ← PARSE(P)
  status ← ValidateCertificate(SenderCert, ExpectedSender, "digitalSignature", TrustedRoots, Now)
  IF status ≠ VALID THEN RETURN (REJECT, "sender certificate: " + status) END IF
  IF VERIFY(SenderCert.publicKey, HASH(header || M), signature) = FALSE THEN
      RETURN (REJECT, "signature invalid") END IF
  IF header.sender ≠ ExpectedSender OR header.recipient ≠ MyEmail THEN
      RETURN (REJECT, "identity mismatch") END IF
  IF header.MessageID IN SeenIDs THEN RETURN (REJECT, "replay") END IF
  ADD header.MessageID TO SeenIDs
  RETURN (ACCEPT, M, SenderCert.subject)
END

ALGORITHM ValidateCertificate(Cert, ExpectedEmail, Usage, TrustedRoots, Now)
BEGIN
  IF no chain from Cert to a member of TrustedRoots THEN RETURN "UNTRUSTED" END IF
  IF any signature in the chain is invalid OR an issuer is not a CA THEN RETURN "BAD_CHAIN" END IF
  IF Now is outside the validity of any certificate in the chain THEN RETURN "EXPIRED" END IF
  IF Cert.email ≠ ExpectedEmail THEN RETURN "WRONG_IDENTITY" END IF
  IF Usage NOT IN Cert.keyUsage THEN RETURN "WRONG_USAGE" END IF
  IF RevocationStatus(Cert) ≠ GOOD THEN RETURN "REVOKED_OR_UNKNOWN" END IF
  RETURN "VALID"
END
```

![Order of operations](Task01/outputs/order.png)

The signature is made on the header and message and then encrypted. This hides who signed from outsiders and binds sender, recipient and message ID to the content. Authenticated encryption detects tampering before any parsing.

### 1.3 Design defence

This is pseudocode because it names inputs, outputs, every decision, its order and every failure result, using language-independent steps and abstract cryptographic operations. It is not program code: there are no libraries, data types or language syntax. It is not informal English: each condition is testable and each path ends in a defined return value, so two engineers would build the same behaviour.

## Task 2: From security requirement to PGP pseudocode

### 2.1 Problem model

| Item | Definition |
|---|---|
| Input | message, sender private key, recipient public keys from the sender's key ring |
| Transmitted output | radix-64 text holding encrypted session key(s), nonce and encrypted compressed (signature and message) |
| Objectives | authentication, integrity, confidentiality, smaller size, safe email transport |
| Constraints | large documents; public-key work is costly; no central CA, so keys are exchanged directly |
| Sender decisions | sign the original message; compress signature and message; encrypt with a new session key; wrap that key with each recipient's public key |
| Receiver needs | its key ID, the wrapped key, nonce, ciphertext, signer key ID and a trusted copy of the signer's public key |

Because there is no CA, each user must check a received key's fingerprint by phone or in person before marking it valid.

### 2.2 Design rule

**Sign the original message, compress the signature with the message, encrypt the result once with a fresh session key, and encrypt only that key with the recipient's public key.** Signing first means the stored signature does not depend on the compression method. Compressing before encryption matters because good ciphertext looks random and will not compress. (Length can still leak information when attacker-chosen text is compressed with secrets.)

### 2.3 Algorithms

```
ALGORITHM PGP_Send(M, KRa, SenderKeyID, Recipients, KeyRing)
INPUT:  message, sender private key KRa, list of recipient identities, sender's key ring
OUTPUT: radix-64 text, or (FAIL, reason)
BEGIN
  IF M is empty OR Recipients is empty THEN RETURN (FAIL, "missing input") END IF
  FOR each R IN Recipients DO
      entry ← KeyRing.lookup(R)
      IF entry is absent THEN RETURN (FAIL, "no key for " + R) END IF
      IF entry is revoked OR expired OR NOT entry.valid THEN RETURN (FAIL, "untrusted key for " + R) END IF
  END FOR
  digest ← HASH(M)
  sig ← (SenderKeyID, SIGN(KRa, digest))
  Z ← COMPRESS(sig || M)
  Ks ← RANDOM_KEY(256) ; nonce ← RANDOM_KEY(96)
  C ← SYM_ENCRYPT(Ks, Z) with nonce, authenticated
  KeyPackets ← empty list
  FOR each R IN Recipients DO
      APPEND (KeyID(R), PK_ENCRYPT(PublicKey(R), Ks)) TO KeyPackets
  END FOR
  ERASE Ks
  RETURN RADIX64_ENCODE(KeyPackets, nonce, C)
END

ALGORITHM PGP_Receive(Text, MyKeyID, KRb, KeyRing)
OUTPUT: (ACCEPT, M, signer) or (REJECT, reason)
BEGIN
  blob ← RADIX64_DECODE(Text)
  IF blob = FAILURE THEN RETURN (REJECT, "bad encoding") END IF
  (KeyPackets, nonce, C) ← PARSE(blob)
  packet ← the entry of KeyPackets whose ID = MyKeyID
  IF packet is absent THEN RETURN (REJECT, "not a recipient") END IF
  Ks ← PK_DECRYPT(KRb, packet.encryptedKey)
  IF Ks = FAILURE THEN RETURN (REJECT, "cannot decrypt") END IF
  Z ← SYM_DECRYPT(Ks, C) with nonce, authenticated
  ERASE Ks
  IF Z = FAILURE THEN RETURN (REJECT, "integrity failure") END IF
  X ← DECOMPRESS(Z) with a maximum output size
  IF X = FAILURE THEN RETURN (REJECT, "bad compressed data") END IF
  (sig, M) ← PARSE(X)
  entry ← KeyRing.lookup(sig.keyID)
  IF entry is absent OR NOT entry.valid THEN RETURN (REJECT, "signer not trusted") END IF
  IF entry is revoked OR expired THEN RETURN (REJECT, "signer key not usable") END IF
  IF VERIFY(entry.publicKey, HASH(M), sig.value) = FALSE THEN RETURN (REJECT, "signature invalid") END IF
  RETURN (ACCEPT, M, entry.owner)
END
```

![PGP pipeline](Task02/outputs/pipeline.png)

### 2.4 Desk-check (done by hand)

M = "MEET AT 9", which is 9 bytes: 4D 45 45 54 20 41 54 20 39.

| Step | Sender value |
|---|---|
| 1 | key ring entry for B is valid, so continue |
| 2 | digest = H1 = HASH("MEET AT 9") |
| 3 | sig = (ID_A, S1 = SIGN(KRa, H1)) |
| 4 | Z = COMPRESS(ID_A, S1, M) = Z1 |
| 5 | Ks and nonce N1 chosen at random |
| 6 | C1 = SYM_ENCRYPT(Ks, Z1) with N1 |
| 7 | E1 = PK_ENCRYPT(KUb, Ks) |
| 8 | T = RADIX64(ID_B, E1, N1, C1) is sent |

| Step | Receiver value |
|---|---|
| 1 | RADIX64_DECODE(T) gives ID_B, E1, N1, C1 |
| 2 | packet with ID_B found |
| 3 | Ks = PK_DECRYPT(KRb, E1) |
| 4 | Z1 = SYM_DECRYPT(Ks, C1), tag correct |
| 5 | DECOMPRESS(Z1) gives ID_A, S1, M |
| 6 | key ring: ID_A is A's valid key KUa |
| 7 | VERIFY(KUa, HASH(M), S1) = TRUE |
| 8 | result (ACCEPT, "MEET AT 9", A) |

A small-text note: for a 9-byte message, compression can make the data longer because of its own header.

### 2.5 Challenge: one ciphertext byte is changed

**Prediction:** decoding and session-key recovery succeed, and authenticated decryption fails. **Affected decision:** IF Z = FAILURE.

| Step | Value |
|---|---|
| 1 | attacker changes one byte: C1 becomes C1' |
| 2 | radix-64 decoding succeeds; packet ID_B is found |
| 3 | Ks is recovered, because E1 is unchanged |
| 4 | SYM_DECRYPT(Ks, C1') = FAILURE (tag mismatch) |
| 5 | result (REJECT, "integrity failure"); nothing is decompressed |

The prediction was correct. With **two recipients**, steps up to C1 are unchanged, and two key packets (ID_B, E1) and (ID_C, E2) are produced: one payload encryption and two public-key encryptions.

## Task 3: IPsec ESP anti-replay and IPsec coverage

### 3.1 State of one Security Association

| Element | Exact meaning |
|---|---|
| Highest | largest sequence number of any packet that passed the integrity check and was accepted (0 at start) |
| Window[d], d = 0..W-1 | TRUE if the packet numbered Highest - d has been accepted |
| W | window width; it bounds the memory needed |
| SPI, keys, lifetime | identify the SA, protect packets and limit its use |

### 3.2 Decision rule

- **Newer than Highest:** it cannot have been seen, so slide the window forward and mark it.
- **Inside the window (Highest - s < W):** it is late but still tracked; accept only if its mark is clear.
- **Older than the window:** the receiver no longer remembers it, so it must drop it to stay safe.
- **Already marked:** it is a replay.
- **When to advance:** only after the ICV is verified.

![Decision rule](Task03/outputs/decision.png)

### 3.3 Pseudocode

```
ALGORITHM InitialiseSA(SPI, Keys, W, Lifetime)
BEGIN
  SA.SPI ← SPI ; SA.Keys ← Keys ; SA.W ← W
  SA.Highest ← 0                      // no packet accepted yet
  SA.Window[0 .. W-1] ← all FALSE     // Window[d] = TRUE means Highest-d was accepted
  SA.ByteCount ← 0 ; SA.Expiry ← Now + Lifetime
  RETURN SA
END

ALGORITHM ProcessInboundESP(Packet, SAD, Now)
OUTPUT: (ACCEPT, inner data, "ok") or (DROP, reason)
BEGIN
  SA ← SAD.lookup(Packet.SPI)
  IF SA is absent THEN RETURN (DROP, "unknown SPI") END IF
  IF Now ≥ SA.Expiry THEN RETURN (DROP, "SA expired") END IF
  s ← Packet.sequence
  IF s = 0 THEN RETURN (DROP, "invalid sequence number") END IF

  // integrity first: no state changes before this succeeds
  IF MAC(SA.Keys.integrity, Packet.SPI || s || Packet.IV || Packet.ciphertext) ≠ Packet.ICV THEN
      RETURN (DROP, "integrity failure") END IF

  IF s > SA.Highest THEN
      shift ← s - SA.Highest
      FOR d ← SA.W-1 DOWN TO 0 DO
          IF d ≥ shift THEN SA.Window[d] ← SA.Window[d - shift]
          ELSE SA.Window[d] ← FALSE END IF
      END FOR
      SA.Highest ← s
      SA.Window[0] ← TRUE
  ELSE
      d ← SA.Highest - s
      IF d ≥ SA.W THEN RETURN (DROP, "older than window") END IF
      IF SA.Window[d] = TRUE THEN RETURN (DROP, "replay") END IF
      SA.Window[d] ← TRUE
  END IF

  inner ← SYM_DECRYPT(SA.Keys.encryption, Packet.IV, Packet.ciphertext)
  IF inner = FAILURE OR padding is invalid THEN RETURN (DROP, "malformed payload") END IF
  SA.ByteCount ← SA.ByteCount + LENGTH(inner)
  RETURN (ACCEPT, inner, "ok")
END

ALGORITHM SendESP(Inner, SA)
BEGIN
  IF SA.NextSequence reaches its maximum OR SA lifetime is nearly over THEN
      NegotiateNewSA(SA.peer) through IKE ; use the new SA END IF
  SA.NextSequence ← SA.NextSequence + 1      // never repeats within one SA
  IV ← fresh value
  c ← SYM_ENCRYPT(SA.Keys.encryption, IV, Inner || padding || nextHeader)
  icv ← MAC(SA.Keys.integrity, SA.SPI || SA.NextSequence || IV || c)
  RETURN (SA.SPI, SA.NextSequence, IV, c, icv)
END
```

### 3.4 Desk-check by hand (W = 4)

Window bits are written for sequence numbers Highest, Highest-1, Highest-2, Highest-3.

| No. | Seq | ICV | Reason | Decision | Highest | Window |
|---|---|---|---|---|---|---|
| start | - | - | - | - | 0 | 0000 |
| 1 | 1 | valid | newer, shift 1 | ACCEPT | 1 | 1000 |
| 2 | 2 | valid | newer, shift 1 | ACCEPT | 2 | 1100 |
| 3 | 5 | valid | newer, shift 3 | ACCEPT | 5 | 1001 |
| 4 | 3 | valid | d = 2, unseen | ACCEPT | 5 | 1011 |
| 5 | 2 | valid | d = 3, already marked | DROP replay | 5 | 1011 |
| 6 | 9 | valid | newer, shift 4, all cleared | ACCEPT | 9 | 1000 |
| 7 | 4 | valid | d = 5, not less than 4 | DROP too old | 9 | 1000 |
| 8 | 7 | invalid | integrity fails | DROP integrity | 9 | 1000 |
| 9 | 7 | valid | d = 2, unseen | ACCEPT | 9 | 1010 |

![Window trace](Task03/outputs/trace.png)

### 3.5 Why integrity comes before the window update

If the window were updated first, an attacker with no key could send one forged packet with a huge sequence number. Highest would jump forward and every genuine packet would then be "older than the window": a denial of service. In the pseudocode, the MAC test returns before any line that writes Highest or Window. Packet 8 above shows this: the forged packet left no trace, so the genuine packet 7 was accepted. (A real gateway may do a quick read-only replay test before the ICV check to save work, but it still updates only afterwards.)

### IPsec architecture

IPsec gives connectionless integrity, data origin authentication, anti-replay and, with ESP, confidentiality. The Security Policy Database decides whether traffic is protected, bypassed or discarded. The Security Association Database holds the keys and state. An SA is one-way, so two-way traffic needs two. Hosts commonly use transport mode; security gateways use tunnel mode.

![Packet layouts](Task03/outputs/layouts.png)

| Feature | AH | ESP |
|---|---|---|
| Confidentiality | none | yes |
| Integrity coverage | payload, AH header and immutable or predictable IP header fields | ESP header, payload and trailer; not the outer IP header |
| Fields excluded | mutable fields such as TTL, checksum, DSCP are treated as zero | outer IP header entirely |
| Through NAT | fails, because the authenticated source or destination address changes | works with UDP encapsulation (port 4500) |
| Anti-replay | sequence number | sequence number |

**Transport mode** protects the transport payload and leaves the original IP addresses visible. **Tunnel mode** protects the whole inner packet, including its addresses, and adds an outer header.

### Combining Security Associations

**Requirement:** a branch host H must prove itself to a laboratory server S end to end, while the inner addresses stay hidden on the Internet. One SA cannot do both, so two are nested:

- SA1: ESP transport mode between H and S (end-to-end protection).
- SA2: ESP tunnel mode between branch gateway G1 and laboratory gateway G2.

![SA bundle](Task03/outputs/bundle.png)

| Step | Place | Action |
|---|---|---|
| 1 | H | apply SA1: IP(H to S), ESP1, [data] |
| 2 | G1 | apply SA2: IP(G1 to G2), ESP2, [IP(H to S), ESP1, [data]] |
| 3 | G2 | check SPI2, ICV, replay; decrypt; remove the outer header |
| 4 | S | check SPI1, ICV, replay; decrypt; deliver data |

### Key management with IKEv2

1. IKE_SA_INIT agrees algorithms, exchanges nonces and Diffie-Hellman values and creates a protected IKE SA.
2. IKE_AUTH authenticates each side (certificate signature or pre-shared key) over the exchange and creates the first pair of IPsec SAs.
3. CREATE_CHILD_SA makes further SAs and rekeys them, optionally with a new Diffie-Hellman exchange for forward secrecy.

Rekeying starts at a soft lifetime (time, bytes or before sequence numbers run out). The new SA pair is installed before the old one is deleted, so traffic continues. At the hard lifetime the old SA and its keys are destroyed, and packets with its SPI are dropped.

## Task 4: Pseudocode forensics

### 4.1 The defect

The decision "signature verifies AND certificate is within its dates" is incomplete. The public key used for verification comes from a certificate **sent with the message**. Passing both tests shows only that the sender holds the private key matching a certificate they chose. TrustedRoots is declared as an input but never used, and the name in the certificate is never compared with the claimed sender.

### 4.2 Failing input

- TrustedRoots = { HospitalRootCA }
- Msg = "Change the dose for bed 7 to 40 mg", From: dr.rao@hospital.test
- SignerCert = a self-signed certificate made by Mallory, with the name dr.rao@hospital.test, valid 2026 to 2028
- Sig = Mallory's signature; Now = 2 January 2027

| Step | Decision in the faulty algorithm | Result |
|---|---|---|
| 1 | digest = HASH(Msg) | D |
| 2 | VERIFY(Mallory's public key, D, Sig) | TRUE |
| 3 | 2026 ≤ Now ≤ 2028 | TRUE |
| 4 | RETURN | **ACCEPT** (wrong) |

The first incorrect decision is step 2: a key from an unverified certificate is treated as Dr. Rao's key. The chain to TrustedRoots should have been checked before the result could mean anything.

A second case: Mallory holds a **genuine** certificate from HospitalRootCA for mallory@hospital.test and signs the same message with From: dr.rao@hospital.test. A chain check alone would pass it, so the identity comparison is also required.

### 4.3 Minimal repair

The original structure is kept; checks are inserted before ACCEPT, and each failure now has its own reason.

```
ALGORITHM AcceptSignedMessage(Msg, Sig, SignerCert, TrustedRoots, Now,
                              Intermediates, ClaimedSender)          // two inputs added
OUTPUT: ACCEPT, or REJECT with a reason
BEGIN
  digest ← HASH(Msg)
  IF VERIFY(SignerCert.publicKey, digest, Sig) = TRUE THEN
      IF SignerCert.notBefore ≤ Now AND Now ≤ SignerCert.notAfter THEN
          // ---- added checks start ----
          chain ← BuildChain(SignerCert, Intermediates, TrustedRoots)
          IF chain = NONE THEN RETURN REJECT("no trusted root") END IF
          FOR each link (child, issuer) IN chain DO
              IF NOT VERIFY(issuer.publicKey, HASH(child.body), child.signature) THEN
                  RETURN REJECT("bad certificate signature") END IF
              IF issuer is not a CA OR "keyCertSign" NOT IN issuer.keyUsage
                 OR path length is exceeded THEN RETURN REJECT("issuer may not sign certificates") END IF
              IF Now is outside issuer validity THEN RETURN REJECT("issuer expired") END IF
          END FOR
          IF "digitalSignature" NOT IN SignerCert.keyUsage
             OR "emailProtection" NOT permitted by SignerCert THEN RETURN REJECT("wrong key usage") END IF
          IF ClaimedSender ≠ SignerCert.emailAddress THEN RETURN REJECT("sender mismatch") END IF
          FOR each cert IN chain below the root DO
              state ← RevocationStatus(cert, Now)
              IF state = REVOKED THEN RETURN REJECT("revoked") END IF
              IF state = UNKNOWN THEN RETURN REJECT("revocation status unavailable") END IF
          END FOR
          // ---- added checks end ----
          RETURN ACCEPT
      END IF
      RETURN REJECT("signer certificate expired or not yet valid")
  END IF
  RETURN REJECT("signature invalid")
END
```

![Validation gates](Task04/outputs/gates.png)

| Case | Result of the repaired algorithm |
|---|---|
| self-signed certificate | REJECT("no trusted root") |
| Mallory's genuine certificate | REJECT("sender mismatch") |
| revoked certificate | REJECT("revoked") |

### 4.4 Regression check

| Input | Original | Repaired |
|---|---|---|
| Dr. Rao's genuine message, but one character altered in transit | signature FALSE, REJECT | REJECT("signature invalid") |
| unaltered genuine message, valid chain, matching email, not revoked | ACCEPT | every added check passes, ACCEPT |

The correct behaviour is preserved in both.

## Task 5: Trust reasoning, web authentication and email filtering

### Pseudocode for all parts

```
ALGORITHM WebOfTrustValidity(TargetKey, KeyRing, Now)
OUTPUT: VALID, INVALID or UNKNOWN
BEGIN
  IF TargetKey is revoked OR expired THEN RETURN INVALID END IF
  full ← 0 ; marginal ← 0 ; unverifiable ← 0 ; counted ← empty set
  FOR each s IN TargetKey.signatures DO
      K ← KeyRing.lookup(s.signerID)
      IF K is absent THEN unverifiable ← unverifiable + 1 ; CONTINUE END IF
      IF K.owner IN counted THEN CONTINUE END IF
      IF K is revoked OR expired THEN CONTINUE END IF          // its signature does not count
      IF NOT K.valid THEN CONTINUE END IF                      // signer's own key must be valid
      IF VERIFY(K.publicKey, HASH(TargetKey || s.userID), s.value) = FALSE THEN CONTINUE END IF
      ADD K.owner TO counted
      IF K.ownerTrust = FULL THEN full ← full + 1
      ELSE IF K.ownerTrust = MARGINAL THEN marginal ← marginal + 1 END IF
  END FOR
  IF full ≥ 1 OR marginal ≥ 2 THEN RETURN VALID END IF
  IF unverifiable > 0 THEN RETURN UNKNOWN END IF
  RETURN INVALID
END

ALGORITHM ValidateChain(Leaf, Intermediates, TrustAnchors, Now)          // S/MIME hierarchy
BEGIN
  path ← BuildPath(Leaf, Intermediates, TrustAnchors)
  IF path = NONE THEN RETURN REJECT("no path to a trust anchor") END IF
  FOR i ← 0 TO LENGTH(path) - 2 DO
      child ← path[i] ; issuer ← path[i+1]
      IF child.issuerName ≠ issuer.subjectName THEN RETURN REJECT("name chaining") END IF
      IF NOT VERIFY(issuer.publicKey, HASH(child.body), child.signature) THEN RETURN REJECT("signature") END IF
      IF Now outside child validity THEN RETURN REJECT("expired") END IF
      IF issuer.basicConstraints.CA ≠ TRUE OR "keyCertSign" NOT IN issuer.keyUsage THEN
          RETURN REJECT("issuer is not a CA") END IF
      IF number of intermediate CAs below issuer > issuer.pathLength THEN RETURN REJECT("path length") END IF
      IF RevocationStatus(child) ≠ GOOD THEN RETURN REJECT("revocation") END IF
  END FOR
  RETURN VALID
END

ALGORITHM AcceptTLSClient(Session, ClientCert, CertificateVerify, ClientFinished, ACL, Now)
BEGIN
  Session.state ← CERT_RECEIVED                    // nothing about the client is proven yet
  IF ClientCert is absent THEN RETURN ABORT("certificate required") END IF
  IF ValidateChain(ClientCert, Session.intermediates, ClientTrustAnchors, Now) ≠ VALID THEN
      RETURN ABORT("bad certificate") END IF
  IF "clientAuth" NOT IN ClientCert.extendedKeyUsage THEN RETURN ABORT("wrong usage") END IF
  Session.state ← CHAIN_VALID                      // the certificate is genuine, holder unproven
  IF NOT VERIFY(ClientCert.publicKey, HASH(Session.transcript), CertificateVerify) THEN
      RETURN ABORT("no proof of private key") END IF
  Session.state ← KEY_PROVEN
  IF ClientFinished ≠ MAC(Session.finishedKey, HASH(Session.transcript)) THEN
      RETURN ABORT("handshake altered") END IF
  IF ClientCert.subject NOT IN ACL OR ACL does not permit the requested resource THEN
      RETURN DENY("not authorised") END IF
  Session.state ← AUTHENTICATED
  RETURN ACCEPT(ClientCert.subject)
END

ALGORITHM ScoreEmail(H, Body)
BEGIN
  score ← 0
  IF H.dmarc = FAIL THEN score ← score + 3 END IF
  IF H.spf = FAIL THEN score ← score + 1 END IF
  IF H.dkim ≠ PASS THEN score ← score + 1 END IF
  IF H.replyTo exists AND Domain(H.replyTo) ≠ Domain(H.from) THEN score ← score + 2 END IF
  IF Body asks urgently for money or a password THEN score ← score + 2 END IF
  IF a link's shown address differs from its real target THEN score ← score + 3 END IF
  IF an attachment can run code THEN score ← score + 3 END IF
  IF H.spf = PASS AND H.dkim = PASS AND H.dmarc = PASS THEN score ← score - 1 END IF
  IF score ≥ 5 THEN RETURN (SPAM_OR_PHISHING, score) ELSE RETURN (LEGITIMATE, score) END IF
END
```

### 5.1 Web of trust applied to Alice's key

![Web of trust](Task05/outputs/wot.png)

All four signatures are assumed to verify and the signers' keys to be valid and unexpired.

| Signer | Owner trust | full | marginal |
|---|---|---|---|
| Carol | Full | 1 | 0 |
| Dave | Marginal | 1 | 1 |
| Eve | Marginal | 1 | 2 |
| Frank | Untrusted | 1 | 2 |

Result: **VALID**. Carol alone is enough, and Dave with Eve would also be enough. If Carol's key were revoked the key stays VALID through Dave and Eve; if Eve's were also expired, full = 0 and marginal = 1, giving INVALID.

### 5.2 Moving to a CA hierarchy

- **Replaced:** "enough introducers that I chose to trust" becomes "a path to a trust anchor".
- **Removed:** personal owner-trust levels and the counting of full and marginal signatures.
- **Added:** path building, trust anchors, basic constraints, key usage, path length and revocation for every link.

![Chain](Task05/outputs/chain.png)

A compromised intermediate CA can issue certificates for **any** name it is permitted to, and every user who trusts the root accepts them until it is revoked. A compromised introducer affects only users who trust that person, and one marginal introducer alone cannot make a key valid.

### 5.3 HTTPS with client certificates

After receiving the certificate the server is in state CERT_RECEIVED: it holds a claim, and anyone could have sent a copy of a public certificate. It must still verify the chain, the usage, the CertificateVerify signature (possession of the private key), the Finished value and the authorisation.

![Handshake states](Task05/outputs/states.png)

| Question | Web server certificate | Email signer certificate |
|---|---|---|
| Identity compared | DNS hostname in the URL | sender's email address |
| Who verifies | the browser, before sending data | the recipient, possibly long afterwards |
| Proof of key | signature over the live handshake | signature over the stored message |
| Time that matters | now | signing time, supported by a timestamp |

### Email header analysis

A constructed suspicious message:

```
From: "Director" <director@hospital.test>
Reply-To: director.office@mail-pay.test
Return-Path: <bounce@mail-pay.test>
Received: from mail-pay.test (203.0.113.45) by mx.hospital.test; Sat, 02 Jan 2027 09:14:05 +0530
Message-ID: <91ac@mail-pay.test>
Date: Sat, 02 Jan 2027 09:13:50 +0530
To: accounts@hospital.test
Authentication-Results: mx.hospital.test; spf=fail smtp.mailfrom=mail-pay.test; dkim=none; dmarc=fail header.from=hospital.test
```

| Field | What it shows |
|---|---|
| From | only the displayed identity; it can be forged |
| Reply-To | replies go to another domain |
| Return-Path | the envelope sender is mail-pay.test, not the hospital |
| Received | the real delivery path; trust only lines added by your own servers |
| Message-ID | created at another domain; a hint, not proof |
| Date | claimed by the sender; compare with the Received time |
| Authentication-Results | SPF, DKIM and DMARC evidence; trust only your own server's line |

### Connecting SPF, DKIM and DMARC to the score

DMARC failure adds the most (3). SPF failure and missing or failed DKIM add 1 each. All three passing subtracts only 1, because a spammer can pass them for a domain they own.

![Classifier](Task05/outputs/classifier.png)

### Labelled test set (scored by hand, threshold 5)

| Msg | Description | True | Points | Score | Predicted | Outcome |
|---|---|---|---|---|---|---|
| M1 | lab report, all checks pass | ham | -1 | -1 | ham | TN |
| M2 | colleague's meeting note, all pass | ham | -1 | -1 | ham | TN |
| M3 | newsletter, other Reply-To, all pass | ham | 2-1 | 1 | ham | TN |
| M4 | genuine mail changed by a mailing list | ham | 3+1+2 | 6 | spam | **FP** |
| M5 | IT password-expiry notice, all pass | ham | 2-1 | 1 | ham | TN |
| M6 | forged director payment request | spam | 3+1+1+2+2 | 9 | spam | TP |
| M7 | look-alike domain, own checks pass, false link | spam | 3+2-1 | 4 | ham | **FN** |
| M8 | forged invoice with runnable attachment | spam | 3+1+1+3 | 8 | spam | TP |
| M9 | phishing: false link, urgency, other Reply-To | spam | 3+2+2-1 | 6 | spam | TP |
| M10 | gift-card request from a hijacked real account | spam | 2-1 | 1 | ham | **FN** |

TP = 3, FP = 1, TN = 4, FN = 2. Precision = 3/4 = 0.75, recall = 3/5 = 0.60, accuracy = 7/10 = 0.70.

**Threshold 4:** M7 is caught, giving TP 4, FN 1, FP 1: precision 0.80 and recall 0.80. These figures come from ten constructed messages and weights chosen by judgement, so they show the method, not real-world performance. Authentication results alone do not solve spam: M4 is a false alarm and M10 passes every check.

## Task 6: Secure communication design for a hospital network

### Stage 1: Interpret the problem

| Need | Assets | Attacker and abilities | Objectives | Constraints |
|---|---|---|---|---|
| Branch to laboratory link | all site traffic | on the path: read, change, replay, inject | confidentiality, integrity, peer authentication, replay protection | bulk data, many applications, fixed sites |
| Report by email | report, patient identity, lab's authority | reads mailboxes, forges mail, alters stored mail | confidentiality to one doctor, authentication, integrity, non-repudiation | recipient offline; message stored and forwarded |
| Appointment web service | bookings and personal data | fake site, network eavesdropper, downgrade | server authentication, confidentiality, integrity | patients have no certificates or shared secrets |

Decisions to make: at which layer to protect each flow, who holds which keys, what is verified before trust and what happens on failure.

### Stage 2: Strategy

![Network](Task06/outputs/network.png)

| Need | Choice | Why this principle fits | Rejected option |
|---|---|---|---|
| Site link | IPsec ESP tunnel mode, IKEv2 with certificates | protects every application between gateways and hides inner addresses | per-application TLS leaves other traffic open |
| Reports | S/MIME: sign, then encrypt | protection stays with the message while stored; signature can be shown to a third party; the hospital can run one CA | TLS protects only each hop and keeps no signature |
| Web booking | TLS 1.3 with a public server certificate | authenticates the server to any browser with no prior secret | S/MIME does not suit interactive requests |

PGP was considered for reports but its personal key checking does not suit a managed hospital group.

### Stage 3: Critical information

| Item | Issued and stored | Renewed and revoked | Verifier checks | If compromised |
|---|---|---|---|---|
| IPsec SA (Highest, Window, keys, lifetime) | created by IKEv2, held in gateway memory | rekey before limits; delete on peer failure | SPI, ICV, then replay; state changes only after ICV | delete SAs, revoke gateway certificate |
| Lab signing key | hospital CA certifies; kept in HSM | yearly; revocation list | chain, dates, usage, email, revocation | revoke, issue new key, review audit log |
| Doctor key pair | hospital CA; smart card | yearly or on leaving | same checks before encrypting | revoke, reissue; old keys kept securely to read old mail |
| Web server key | public CA; server or HSM | short-lived, automated | chain, hostname, dates | replace certificate and revoke |

### Stage 4: Pseudocode

```
ALGORITHM SendLabReport(Report, PatientID, DoctorEmail, LabSignKey, LabCert, Directory, Now)
OUTPUT: (SENT, ReportID) or (FAIL, reason)
BEGIN
  IF Report is empty OR DoctorEmail is not on the order for PatientID THEN RETURN (FAIL, "bad request") END IF
  DocCert ← Directory.lookup(DoctorEmail, "keyEncipherment")
  IF DocCert is absent THEN RETURN (FAIL, "no certificate") END IF
  IF ValidateCertificate(DocCert, DoctorEmail, "keyEncipherment", HospitalRoots, Now) ≠ VALID THEN RETURN (FAIL, "doctor certificate rejected") END IF
  IF ValidateCertificate(LabCert, LabEmail, "digitalSignature", HospitalRoots, Now) ≠ VALID THEN RETURN (FAIL, "lab certificate rejected") END IF
  ReportID ← UniqueIdentifier()
  signed ← (ReportID, PatientID, LabEmail, DoctorEmail, Now, Report)
  sig ← SIGN(LabSignKey, HASH(signed))
  Ks ← RANDOM_KEY(256) ; nonce ← RANDOM_KEY(96)
  C ← SYM_ENCRYPT(Ks, signed || sig || LabCert) with nonce, authenticated
  EK ← PK_ENCRYPT(DocCert.publicKey, Ks) ; ERASE Ks
  AuditLog.append(ReportID, HASH(signed), sig, Now)
  IF TransmitEmail(DoctorEmail, ENCODE(EK, nonce, C)) fails THEN RETURN (FAIL, "transport") END IF
  RETURN (SENT, ReportID)
END

ALGORITHM ReceiveLabReport(Mail, MyEmail, MyPrivateKey, SeenReports, Now)
OUTPUT: (ACCEPT, report) or (REJECT, reason)
BEGIN
  (EK, nonce, C) ← DECODE(Mail)
  IF decoding fails THEN RETURN (REJECT, "malformed") END IF
  Ks ← PK_DECRYPT(MyPrivateKey, EK)
  IF Ks = FAILURE THEN RETURN (REJECT, "not for this key") END IF
  P ← SYM_DECRYPT(Ks, C) with nonce, authenticated ; ERASE Ks
  IF P = FAILURE THEN RETURN (REJECT, "altered in transit") END IF
  (signed, sig, LabCert) ← PARSE(P)
  IF ValidateCertificate(LabCert, LabEmail, "digitalSignature", HospitalRoots, Now) ≠ VALID THEN RETURN (REJECT, "lab certificate") END IF
  IF NOT VERIFY(LabCert.publicKey, HASH(signed), sig) THEN RETURN (REJECT, "signature") END IF
  IF signed.doctor ≠ MyEmail THEN RETURN (REJECT, "wrong recipient") END IF
  IF signed.ReportID IN SeenReports THEN RETURN (REJECT, "duplicate report") END IF
  ADD signed.ReportID TO SeenReports
  Store(signed, sig, LabCert)                  // evidence for non-repudiation
  RETURN (ACCEPT, signed.Report)
END

ALGORITHM BranchGatewayReceive(Packet, SAD, Now)
BEGIN
  (decision, inner, reason) ← ProcessInboundESP(Packet, SAD, Now)      // Task 3
  IF decision = DROP THEN Log(Packet.SPI, Packet.sequence, reason) ; RETURN DROP END IF
  IF inner addresses are not allowed by the policy of this SA THEN
      Log("policy violation") ; RETURN DROP END IF
  Forward(inner) ; RETURN FORWARDED
END

ALGORITHM AcceptPatientConnection(ClientHello, ServerPolicy)
BEGIN
  IF ClientHello offers no version ≥ ServerPolicy.minimumVersion THEN RETURN ABORT("protocol version") END IF
  suite ← strongest authenticated-encryption suite offered by both
  IF suite = NONE THEN RETURN ABORT("no common suite") END IF
  send ServerHello, certificate chain, signature over the handshake, Finished
  IF client Finished does not verify THEN RETURN ABORT("handshake altered") END IF
  allow requests only over this protected channel ; RETURN ESTABLISHED
END
// ValidateCertificate is the routine defined in Task 1 (roots = hospital CA).
```

![Report protection](Task06/outputs/report_flow.png)

### Stage 5: Desk-check for one report to Dr. Rao

| Step | Value or check | Decision |
|---|---|---|
| 1 | Report R = "HbA1c 7.9", patient P-2041, dr.rao@hospital.test on the order | continue |
| 2 | DocCert chain, dates, email, usage, revocation | VALID |
| 3 | LabCert | VALID |
| 4 | signed = (ID-77, P-2041, lab, dr.rao, T1, R); sig = SIGN(KR_lab, HASH(signed)) | created |
| 5 | C = encrypt with Ks; EK = PK_ENCRYPT(KU_rao, Ks) | sent |
| 6 | Dr. Rao: PK_DECRYPT(KR_rao, EK) gives Ks | success |
| 7 | authenticated decryption of C | success |
| 8 | lab certificate and VERIFY(KU_lab, HASH(signed), sig) | TRUE |
| 9 | signed.doctor = dr.rao; ID-77 not seen | pass |
| 10 | store evidence, add ID-77 | **ACCEPT report** |

### Stage 6: Attacks on the design

![Attacks](Task06/outputs/attacks.png)

**A. Replayed IPsec packet.** Challenging because the copy has a genuine ICV. Prediction: dropped. Trace: SPI found; ICV valid; sequence 120, Highest = 900, W = 64, so d = 780 ≥ 64: DROP "older than window". If sent at once instead, its window mark gives DROP "replay". Critical check: the window. Residual: after a rekey the old SPI no longer exists, so it is also dropped.

**B. Stolen laboratory signing key.** Challenging because forged signatures are mathematically valid. Prediction: accepted until revocation. Trace: certificate VALID, signature TRUE, new ID: ACCEPT. After revocation: ValidateCertificate returns REVOKED_OR_UNKNOWN: REJECT. **The attack is not stopped at first.** The failed assumption is that only the lab holds the key. Reduce with an HSM, audit-log comparison and fast revocation.

**C. Fake certificate for the doctor's email.** Challenging because the name and email look correct. Prediction: rejected. Trace at the lab: no chain from the certificate to the hospital root: FAIL "doctor certificate rejected", nothing is encrypted to the attacker. Residual: if the hospital CA itself issued a wrong certificate, the check would pass.

**D. Downgrade to an old TLS version.** Challenging because an attacker can edit the ClientHello. Prediction: refused. Trace: offered version 1.0 is below the minimum 1.2: ABORT. Any edit to a higher handshake also fails the Finished check because it covers the transcript. Residual: a client or server left with old versions enabled.

**Wider limits.** Endpoint malware reads data before encryption, and email headers still reveal who wrote to whom. RSA and elliptic-curve keys are at risk from future quantum computers, so plan for post-quantum algorithms.
