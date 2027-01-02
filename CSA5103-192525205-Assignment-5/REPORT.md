# Assignment 5 (CO4, Part II): Implement, Test, Attack and Harden

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |
| Faculty | Karthikeyan C |
| Maximum marks | 50 |

**Scope and safety.** All tests ran on one isolated machine with generated test keys and made-up data. Nothing outside it was scanned or intercepted. Python with the cryptography library and OpenSSL were used. The ESP and email-domain parts are simulations: strongSwan and packet-capture tools were not available. Private keys are generated at run time and deleted afterwards.

This assignment continues Part I (Assignment 4).

## Task 1: PGP-style secure mail engine

### 1.1 Implementation

common/pgp.py holds the format and checks; Task01/mailtool.py is the command-line tool. Order: sign (RSA-PSS 3072), compress, encrypt once (AES-256-GCM), wrap the session key per recipient (RSA-OAEP), base64. The header and key packets are authenticated as GCM associated data. Each failure has its own non-zero exit status.

![Pipeline](Task01/outputs/pipeline.png)

### 1.2 Protocol behaviour

![Keys](Task01/outputs/keys_used.png)
![Sizes](Task01/outputs/sizes.png)

**Program output**

```
$ mailtool.py send -s alice -r bob work/m.txt work/m.asc
session_key_id: caed2592901ea229
plain: 972
signature: 384
before_compress: 1376
after_compress: 523
key_packets: 392
ciphertext: 539
binary: 965
base64: 1288
public_ops: 2
symmetric_ops: 1
exit status 0
$ mailtool.py receive -u bob -t alice work/m.asc
checks passed: encoding, header, recipient, session key, GCM tag, size limit, signer trusted, signature
signature: VALID, signer: alice 485ddbb637d7416c
message: Patient P-2041: continue metformin 500 mg twice daily. Review HbA1c in 3 months. Patient P-2041: continue metformin 500 mg twice daily. Review HbA1c in 3 months. Patient P-2041: continue metformin 500
exit status 0

LABELLED VIEW (hex, first bytes of each part)
  magic + recipient count                                       10 B  5356442d504750310001
  recipient key id                                               8 B  7c1f64f22b97988f
  RSA-OAEP wrapped session key                                 384 B  72f0bf58bf3985ac0ebff53daee36fda
  GCM nonce                                                     12 B  89984c5ca890553ef27f0339
  ciphertext of compressed (signer id | signature | message)   522 B  e828eba350784799c7e1506e020c5134
  GCM tag                                                       16 B  b7311f4e7da83ce45e26a9eb677a7aea
  base64 begins: U1ZELVBHUDEAAQAAAYh8H2TyK5eYj3Lwv1i/OYWsDr/1Pa7jb9pfBGbG9QM6kGuZ

PREDICTIONS: each extra recipient adds 392 bytes and 1 public-key operation; symmetric ops stay 1;
 a 10x message raises the size much less than 10x here because repeated text compresses; recipients change the number of public-key operations, message size does not change it
['1 recipient', 972, 521, 963, 1284, 2, 1, '125.75']
['5 recipients', 972, 523, 2533, 3380, 6, 1, '125.76']
['10x repeated text', 9720, 597, 1039, 1388, 2, 1, '124.24']
['random text', 936, 1270, 1712, 2284, 2, 1, '124.27']
['10x random text', 9720, 8008, 8450, 11268, 2, 1, '124.07']

BOUNDARY AND TAMPER CASES
$ mailtool.py receive -u bob -t alice work/t.asc
ERROR 5: integrity check failed: message or header altered
exit status 5
$ mailtool.py receive -u mallory -t alice work/m.asc
ERROR 3: you are not a recipient of this message
exit status 3
$ mailtool.py receive -u bob -t alice work/f.asc
ERROR 6: signer key 01ee13c9ee937081 is not in your validated key ring
exit status 6
$ mailtool.py receive -u bob -t alice work/e.asc
checks passed: encoding, header, recipient, session key, GCM tag, size limit, signer trusted, signature
signature: VALID, signer: alice 485ddbb637d7416c
message:
exit status 0
$ mailtool.py receive -u bob -t alice work/g.asc
ERROR 2: bad base64 encoding
exit status 2
```

The signature adds a fixed 384 bytes, compression removes most of the repeated text, each recipient costs 392 bytes (8-byte key ID and 384-byte wrapped key), and GCM adds a 16-byte tag. Only a hash-based identifier of the session key is shown, never the key.

### 1.3 Requirement change

![Measured](Task01/outputs/requirement_change.png)
![Size graph](Task01/outputs/size_graph.png)

- The operation counts matched the prediction: 2 public-key operations for one recipient, 6 for five, always one symmetric encryption.
- Size depends on how well text compresses: 10 times more repeated text barely changed it, while 10 times more random text grew it almost in proportion (base64 random text still compresses a little).
- The number of recipients changes public-key work more, but send time stayed near the same because one RSA signature dominates and wrapping with a public key is cheap.

### 1.4 Boundary and tamper tests

A changed ciphertext byte, a wrong recipient, a signature from an unknown key, an empty message and bad encoding were chosen because each reaches a different check. The outputs above show a safe, specific failure for each; the empty message is accepted correctly.

## Task 2: S/MIME and comparison with PGP

![Hierarchy](Task02/outputs/hierarchy.png)
![Receive steps](Task02/outputs/smime_steps.png)

### 2.1 Normal case

**Program output**

```
S/MIME NORMAL CASE: exit 0 CMS Verification successful
receiver validation sequence: 1 decrypt with User2 key | 2 verify signature over content | 3 build chain | 4 check dates, CA flags, purpose | 5 CRLs | 6 email match
u1.pem: OK
Chain:
depth=0: CN = User One, emailAddress = user1@hospital.test (untrusted)
depth=1: CN = SVD Lab Issuing CA (untrusted)
depth=2: CN = SVD Lab Root CA
subject=CN = User One, emailAddress = user1@hospital.test
issuer=CN = SVD Lab Issuing CA
user1@hospital.test
notBefore=Jan  1 04:18:15 2027 GMT
notAfter=Apr  2 04:18:15 2027 GMT
[expired certificate] predicted: reject: dates | exit 4 | first rejecting step: validity period | certificate has expired
   raw: 8030858A0A7F0000:error:17000064:CMS routines:cms_signerinfo_verify_cert:certificate verify error:../crypto/cms/cms_smime.c:289:Verify error: certificate has exp
[untrusted CA] predicted: reject: chain | exit 4 | first rejecting step: chain building | unable to get local issuer certificate
   raw: 80201E7ED27F0000:error:17000064:CMS routines:cms_signerinfo_verify_cert:certificate verify error:../crypto/cms/cms_smime.c:289:Verify error: unable to get local
```

For PGP the receiver unwraps the key, checks the GCM tag, looks up the signer in the validated ring and verifies the signature (Task 1 output).

### 2.2 Breaking the trust assumptions

![Failures](Task02/outputs/failures.png)

Each case was predicted first and rejected at the predicted step. A valid signature is not enough: in the email-mismatch and revoked cases the mathematics is correct but the identity is not acceptable. With PGP, a key signed by two marginal introducers was accepted; with only one it was reported as not validated.

### 2.3 Engineering comparison

![Comparison](Task02/outputs/comparison.png)

The S/MIME message is larger because it carries certificates and uses MIME and PEM encoding. Its benefit is that a stranger can be verified without contacting anyone, provided the root is trusted.

### 2.4 Changed requirement

For 5,000 employees and customers across organisations, **choose S/MIME**. In the tests, S/MIME verified a sender from the message's own certificate chain, while the PGP-style tool refused a correctly signed message until the key had been validated by hand or by enough introducers. The cost is running or buying CA services, issuing certificates and publishing CRLs. Partner organisations must agree on trusted roots.

## Task 3: IPsec ESP processing and attack lab

![Tunnel path](Task03/outputs/tunnel.png)

The packet is outer IPv4, SPI, sequence number, IV, encrypted inner packet with padding, and a 16-byte ICV. AES-256-GCM provides both encryption and the ICV. The receiver looks up the SA, verifies the ICV, then checks the 32-packet window. The run writes a pcap file of the simulated packets that can be opened in Wireshark.

### Stage A and B: normal traffic, replay and reordering

![Replay](Task03/outputs/replay.png)

**Program output**

```
SA: spi=0x00001001 mode=tunnel cipher=AES-256-GCM window=32 peers 203.0.113.1 -> 198.51.100.1 (keys derived, not printed)

STAGE A: normal protection
ACCEPT spi=0x00001001 seq=1 highest=1 window=00000000000000000000000000000001 ICV=ok
   decapsulated: 10.1.0.5 -> 10.2.0.9 vital-reading #001 HR=72
ACCEPT spi=0x00001001 seq=2 highest=2 window=00000000000000000000000000000011 ICV=ok
   decapsulated: 10.1.0.5 -> 10.2.0.9 vital-reading #002 HR=72
ACCEPT spi=0x00001001 seq=3 highest=3 window=00000000000000000000000000000111 ICV=ok
   decapsulated: 10.1.0.5 -> 10.2.0.9 vital-reading #003 HR=72
ACCEPT spi=0x00001001 seq=4 highest=4 window=00000000000000000000000000001111 ICV=ok
   decapsulated: 10.1.0.5 -> 10.2.0.9 vital-reading #004 HR=72
ACCEPT spi=0x00001001 seq=5 highest=5 window=00000000000000000000000000011111 ICV=ok
   decapsulated: 10.1.0.5 -> 10.2.0.9 vital-reading #005 HR=72
state after stream: highest 100 window 01111111111111101111111111111111

STAGE B: predictions recorded before execution (W = 32, highest = 100)
[exact replay of 100] predicted DROP | got DROP | DROP seq=100 replay (d=0)
[delayed W/2: seq 84 (d=16)] predicted ACCEPT | got ACCEPT | ACCEPT spi=0x00001001 seq=84 highest=100 window=01111111111111111111111111111111 ICV=ok
[window edge: seq 69 (d=31)] predicted ACCEPT | got ACCEPT | ACCEPT spi=0x00001001 seq=69 highest=100 window=11111111111111111111111111111111 ICV=ok
[just outside: seq 68 (d=32)] predicted DROP | got DROP | DROP seq=68 older than window (d=32)
[far delayed: seq 50 (d=50)] predicted DROP | got DROP | DROP seq=50 older than window (d=50)
[replay with sequence changed to 101] predicted DROP | got DROP | DROP spi=0x00001001 seq=101 ICV failure
[seq 84 again] predicted DROP | got DROP | DROP seq=84 replay (d=16)

STAGE C: tamper and misconfiguration
DROP spi=0x00001001 seq=101 ICV failure | response to sender: None
DROP spi=0x00009999 unknown SPI | response to sender: None
last sequence number used: True
SENDER: sequence space exhausted: rekey required
after rekey: ACCEPT spi=0x00001002 seq=1 highest=1 window=000000000000000
old SA packet: DROP spi=0x00001001 unknown SPI

first packet on the wire (hex): 450000640001000040321431cb007101c6336401000010010000000100000000000000013f768f1b59411f68040f6237 ...

STAGE D: AH vs ESP behind NAT
AH verify after TTL change: True
AH verify after NAT source rewrite: False
ESP verify after NAT source rewrite: True
```

All predictions matched. The boundary is exact: 31 behind the highest number is accepted and 32 behind is dropped.

### Stage C: tamper and misconfiguration

The sender receives no reply for any drop, so it cannot learn which check failed; the specific reason goes only to the local log (Task03/outputs/events.log). Differences in processing time could still leak something and are not addressed here. When sequence numbers run out the sender refuses to wrap around and a new SA with new keys replaces the old one.

### Stage D: protection coverage, NAT and IKE

![Coverage](Task03/outputs/coverage.png)
![SA setup](Task03/outputs/ike.png)

1. Transport mode leaves the original IP header visible. Tunnel mode hides the inner header but leaves the new outer header visible.
2. AH covers the IP addresses, so a NAT rewrite breaks it (a TTL change does not). ESP does not cover the outer header and still verifies. Real NAT traversal also uses UDP port 4500.
3. IKEv2 authenticates the peers, agrees algorithms, runs Diffie-Hellman, derives child SA keys and rekeys before time, byte or sequence limits. Its own later messages are encrypted and integrity protected. The lab uses a simplified signed X25519 exchange, not real IKEv2.

## Task 4: Web service security

### 4.1 Secure service

A local HTTPS server offers /status (public) and /patient/2041 (client certificate required). It allows TLS 1.2 or later, checks client certificates against the lab CA and sends security headers.

**Program output**

```
TASK 4.1 normal calls
negotiated: TLSv1.3 TLS_AES_256_GCM_SHA384
HTTP/1.0 200 OK
Server: BaseHTTP/0.6 Python/3.12.3
Date: Sat, 02 Jan 2027 04:18:21 GMT
Content-Type: application/json
Content-Length: 16
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'none'
X-Content-Type-Options: nosniff
Cache-Control: no-store

{"status": "ok"}
negotiated: TLSv1.3 TLS_AES_256_GCM_SHA384
HTTP/1.0 200 OK {"id": "P-2041", "note": "test record", "client": "clinic-07"}

SERVER CHAIN AND CLIENT-SIDE VALIDATION
  0 s:CN = localhost
  i:CN = SVD Lab Issuing CA
  1 s:CN = SVD Lab Issuing CA
  i:CN = SVD Lab Root CA
  Peer signature type: RSA-PSS
  Server Temp Key: ECDH, secp384r1, 384 bits
  Verification: OK
  Verified peername: localhost
  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
  Verify return code: 0 (ok)
checks: chain to SVD Lab Root CA, signatures, validity dates, CA constraints, serverAuth usage, hostname = localhost

TASK 4.2 HANDSHAKE MESSAGES (openssl -msg; >>> client sends, <<< server sends)
  >>> Handshake [length 011f], ClientHello
  <<< Handshake [length 00bb], ServerHello
  <<< Handshake [length 0006], EncryptedExtensions
  <<< Handshake [length 0027], CertificateRequest
  <<< Handshake [length 0891], Certificate
  <<< Handshake [length 0188], CertificateVerify
  <<< Handshake [length 0034], Finished
  >>> ChangeCipherSpec [length 0001]
  >>> Handshake [length 089e], Certificate
  >>> Handshake [length 0188], CertificateVerify
  >>> Handshake [length 0034], Finished
  <<< Handshake [length 0549], NewSessionTicket

TASK 4.3 predictions first, then execution
[(a) expired server certificate] predicted: fail at certificate validation | observed: failed (certificate has expired)
[(b) connect using IP address] predicted: fail at name check | observed: failed (IP address mismatch, certificate is not valid for '127.0.0.1'.)
[(c) server limited to TLS 1.0] predicted: fail at version negotiation | observed: failed (TLSV1_ALERT_PROTOCOL_VERSION)
[(d) no client certificate] predicted: handshake ok, HTTP 403 | observed: connected (HTTP/1.0 403 Forbidden)

TASK 4.4 downgrade experiment (localhost only)
weak server, weak-only client: CONNECTED with TLSv1 AES128-SHA
fixed server, weak-only client: REFUSED: TLSV1_ALERT_PROTOCOL_VERSION
```

### 4.2 Handshake

![Handshake](Task04/outputs/handshake.png)

ClientHello and ServerHello carry the key shares and are visible. The ECDHE group is secp384r1. Everything after ServerHello is encrypted with handshake keys, including both Certificate messages. Application data is protected with traffic keys after the Finished messages. This evidence comes from OpenSSL message logging, not Wireshark.

### 4.3 Predictions

![Predictions](Task04/outputs/predictions.png)

In case (d) the TLS handshake succeeds because the certificate is optional at TLS level; the application refuses the protected path with 403.

### 4.4 Downgrade

The weak configuration accepted TLS 1.0 with AES128-SHA, shown above. After restoring a minimum of TLS 1.2 the same client was refused. The weak setting was unsafe because TLS 1.0 and CBC with SHA-1 are obsolete and have known attacks, and the suite has no forward secrecy.

### 4.5 Extension: mobile app and third-party laboratories

- Use a separate issuing CA for laboratories, with short-lived certificates and automatic renewal.
- A shared certificate inside a mobile app can be extracted. Use per-device keys in secure hardware, or OAuth with proof of possession, plus user login.
- Authorise each client for its own patients and actions; authentication alone is not enough.
- Check revocation (OCSP or CRL) at the server, keep an API client register and log access.
- New risks: stolen devices, a partner's weak key handling, over-broad access and a larger public attack surface.

## Task 5: SPF, DKIM and DMARC

The DNS records are simulated in Task05/outputs/dns_zone.json. DKIM uses RSA-2048 with SHA-256 and a simplified relaxed canonicalisation written for this lab.

![Checks](Task05/outputs/checks.png)

| Mechanism | What it authenticates | Published in DNS | Checked |
|---|---|---|---|
| SPF | sending IP for the envelope domain | list of allowed addresses | connection IP |
| DKIM | a signing domain over chosen headers and body | public key under a selector | body hash and signature |
| DMARC | that a pass belongs to the visible From domain | policy and alignment mode | alignment of SPF or DKIM |

![Outcomes](Task05/outputs/outcomes.png)

**Program output**

```
[M1 legitimate] predicted DMARC: pass
  SPF  : ip=192.0.2.10 envelope domain=hospital.test evidence=ip4:192.0.2.10 -> pass
  DKIM : d=hospital.test body hash and header signature match -> pass
  DMARC: visible From=hospital.test SPF aligned=True DKIM aligned=True -> pass, action deliver

[M2 spoofed, unauthorised server] predicted DMARC: fail
  SPF  : ip=203.0.113.99 envelope domain=hospital.test evidence=v=spf1 ip4:192.0.2.10 -all -> fail
  DKIM : d=None no signature -> none
  DMARC: visible From=hospital.test SPF aligned=False DKIM aligned=False -> fail, action reject

[M3 mailing list modifies] predicted DMARC: fail
  SPF  : ip=198.51.100.20 envelope domain=list.test evidence=ip4:198.51.100.20 -> pass
  DKIM : d=hospital.test body hash mismatch -> fail
  DMARC: visible From=hospital.test SPF aligned=False DKIM aligned=False -> fail, action reject

[M4 SPF passes for another domain] predicted DMARC: fail
  SPF  : ip=203.0.113.66 envelope domain=attacker.test evidence=ip4:203.0.113.66 -> pass
  DKIM : d=None no signature -> none
  DMARC: visible From=hospital.test SPF aligned=False DKIM aligned=False -> fail, action reject

[M5 plain forwarding, unchanged] predicted DMARC: pass
  SPF  : ip=198.51.100.20 envelope domain=hospital.test evidence=v=spf1 ip4:192.0.2.10 -all -> fail
  DKIM : d=hospital.test body hash and header signature match -> pass
  DMARC: visible From=hospital.test SPF aligned=False DKIM aligned=True -> pass, action deliver
```

A message can pass SPF and still fail DMARC (M3, M4). A genuine message can fail: the mailing list in M3 changed the body and used its own envelope domain. Forwarding (M5) broke SPF but DKIM survived.

**Deployments.** A (small company, one server): publish SPF, sign with DKIM, start DMARC at p=none, read reports, then reject. B (many third-party senders): each needs aligned DKIM with its own selector, and SPF includes must stay within the lookup limit. C (lists and forwarders): rely on DKIM surviving unchanged content; lists that modify mail may rewrite From or add ARC records. None of the three encrypts content or proves which person wrote it, so they do not replace PGP or S/MIME.

## Task 6: Secure mailing at scale

### 6.1 Problem model

**Input:** message, recipient list, key store. **Output:** one encrypted message and a report of skipped recipients. **Objective:** only currently trustworthy keys can decrypt. **Constraints:** keys expire, are revoked and replaced; the body is encrypted once. For each recipient keep identity, public key, fingerprint, validity dates, revocation status and trust level.

### 6.2 Key-state model

Key[recipient] = list of (public key, not before, not after, revoked, trust, fingerprint), newest first.

| State | Reached by | Encrypt? |
|---|---|---|
| unverified | new key, fingerprint not checked | no |
| valid | fingerprint verified, in date, not revoked | yes |
| expired or not yet valid | dates | no |
| revoked | loss or compromise (permanent) | no |
| superseded | rollover | no; old private key kept to read old mail |

![Life cycle](Task06/outputs/key_states.png)

A random session key encrypts the message once and is wrapped separately for each valid key (X25519, HKDF, AES-GCM). An invalid recipient is skipped and reported to the sender; if none is valid, nothing is sent.

### 6.3 and 6.4 Implementation and validation

![Validation](Task06/outputs/validation.png)

**Program output**

```
HAND-DERIVED EXPECTATION: alice, bob, erin can decrypt; carol (expired) and dave (revoked) cannot
Recipients valid: 3 | skipped: 2 (1 expired, 1 revoked)
succeeded: ['alice', 'bob', 'erin']
skipped: [('carol', 'expired'), ('dave', 'revoked')]
final size 343 bytes | public-key operations 3 | symmetric operations 1
  alice  state=valid    expected decrypts actual decrypted
  bob    state=valid    expected decrypts actual decrypted
  carol  state=expired  expected cannot   actual cannot: no key packet for this recipient
  dave   state=revoked  expected cannot   actual cannot: no key packet for this recipient
  erin   state=valid    expected decrypts actual decrypted
ROLLOVER bob: new key decrypts new mail: True | old private key still reads old mail: True
old key reads new mail: False
after revoking bob's new key: no valid recipient: nothing sent
missing key: no valid recipient: nothing sent
TEN-USER RUN: Recipients valid: 8 | skipped: 2 (1 expired, 1 revoked)
Public-key operations: 8 | Symmetric operations: 1
n,public,symmetric,bytes,ms = [1, 1, 1, 167, '0.2']
n,public,symmetric,bytes,ms = [10, 10, 1, 959, '0.9']
n,public,symmetric,bytes,ms = [100, 100, 1, 8879, '8.4']
n,public,symmetric,bytes,ms = [1000, 1000, 1, 88079, '84.9']
n,public,symmetric,bytes,ms = [10000, 10000, 1, 880079, '851.1']
200,000 subscribers would need 200000 wraps and about 17.6 MB of key packets in one message
```

The expectation was written before running, and each of the five recipients then attempted real decryption. Agreement in both directions, including the two who must fail, is better evidence than a success message. It covers these cases only.

### 6.5 Growth in cost

![Growth table](Task06/outputs/growth.png)
![Growth graph](Task06/outputs/growth_graph.png)

The message body is encrypted once because every recipient shares the session key. Wrapping that key depends on each recipient's public key, so it repeats n times: public-key work and size (88 bytes per recipient) grow linearly.

### 6.6 200,000 subscribers

Per-recipient wrapping would put about 17.6 MB of key packets in the message and need 200,000 wraps and 200,000 managed keys. The changed property is scale without individual key management. Investigate a **secure portal**: send a notice by email and let each subscriber log in over TLS to read it. This gives up end-to-end encryption (the server can read content), offline reading and per-message proof to the recipient; it gains central revocation and audit. Group keys are another option but every removal needs a new key.

### 6.7 Reflection

Hybrid encryption reduced bulk encryption to one operation, even for 10,000 recipients. It did not decide who should receive the session key. My engine still had to reject Carol's expired key and Dave's revoked key; without those checks they would have received working key packets. After Bob's rollover the old key could not read new mail but was still needed for old mail. Efficiency solves the cost of encryption; identity, expiry, revocation and private-key protection remain.

## Software engineering notes

Key handling, cryptography, validation and input/output are in separate modules. Only vetted primitives are used, signature and tag comparisons happen inside the library, private key files are created with owner-only permission in temporary folders, and no private key or session key is printed. The prototypes are not hardened for production.
