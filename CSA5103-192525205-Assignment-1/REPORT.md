**SAVEETHA SCHOOL OF ENGINEERING, SIMATS**

**CSA5103 – CRYPTOGRAPHY AND NETWORK SECURITY**

**ASSIGNMENT 1 (CO1)**

Evaluate, Design and Defend a Secure Patient-Record Exchange Strategy
for a Multi-Hospital Healthcare Network

| **Field**       | **Details**                                 |
|-----------------|---------------------------------------------|
| Name            | Saai Vardhan D                              |
| Register number | 192525205                                   |
| Programme       | B.Tech AIML                                 |
| Course          | CSA5103 – Cryptography and Network Security |
| Slot            | C                                           |
| Term            | HS1 Dec – Mar 2027 (UG)                     |
| Faculty         | Karthikeyan C                               |
| Total marks     | 50                                          |
| Submission date |                                             |

# Scope, Data and Overall Recommendation

**All patient data, clinical notes, scans and keys in this report are
FICTIONAL or simulated by code. The attacks were really run against the
ciphers, and every number below is produced by the programs in the
repository. Nothing was tested on real hospital data or a real
network.**

Method note: the question text contains full wording only for Task 1.
Tasks 2 to 7 follow the six requirement bullets in the Design Challenge,
and the Design Challenge itself is Task 8. Marks per task are not shown
in the text I had, so none are stated.

Result in one paragraph: every classical cipher tested was broken on
realistic clinical text. Monoalphabetic substitution was the strongest
but still fell to 100% recovery at 1,000 letters and 99.8% at 10,000.
The checksum and image-encryption methods each have a clear weakness
shown below. Classical techniques therefore cannot protect real patient
data on a public network, and the design here is a best-effort layered
design under the stated constraint, with its limits listed in Task 7.

<img src="report_assets/media/image1.png"
style="width:6.6in;height:2.12667in" />

Figure 1: Recommended layered design (classical techniques plus access
control and procedure)

# Task 1 – Evaluate Threats, Attacks and Risks

**Table 1: Terms**

| **Term**      | **Meaning**                                 | **Example in this scenario**                                         |
|---------------|---------------------------------------------|----------------------------------------------------------------------|
| Threat        | A possible danger or actor                  | An insider at a satellite clinic who copies messages                 |
| Vulnerability | A weakness that can be used                 | Ciphertext carries no integrity check, and all clinics share one key |
| Attack        | An action that uses a vulnerability         | Changing a dose in a captured prescription message and forwarding it |
| Risk          | Likelihood × impact of an attack succeeding | Altered dose: likelihood 4 × impact 5 = 20                           |

**Table 2: Risk table (likelihood L and impact I on 1–5; impact is the
larger of privacy and patient-safety impact)**

| **Rank** | **Attack**                               | **Type** | **Vulnerability used**                    | **L** | **I** | **Risk** | **Reason for ratings**                                         |
|----------|------------------------------------------|----------|-------------------------------------------|-------|-------|----------|----------------------------------------------------------------|
| 1        | Modification of prescriptions/lab values | Active   | Classical ciphers give no integrity check | 4     | 5     | 20       | Ciphertext can be altered unnoticed; a wrong dose can harm     |
| 2        | Eavesdropping on records                 | Passive  | Public network and weak reused keys       | 5     | 4     | 20       | Traffic is easy to capture and classical ciphers can be broken |
| 3        | Masquerade as a doctor                   | Active   | Shared keys, no authentication            | 3     | 5     | 15       | Anyone holding the key can issue orders                        |
| 4        | Replay of old orders                     | Active   | No sequence numbers or timestamps         | 3     | 4     | 12       | A valid old order can be sent again                            |
| 5        | Denial of service on records system      | Active   | Single central hospital                   | 3     | 4     | 12       | Clinics lose access to records during care                     |
| 6        | Traffic analysis                         | Passive  | Message size and timing are visible       | 4     | 2     | 8        | Reveals which clinic consults which specialist                 |

<img src="report_assets/media/image2.png"
style="width:4.6in;height:3.26452in" />

Figure 2: Risk matrix of the six attacks

Scale used. Likelihood: 5 = occurs routinely (public network traffic is
always visible), 3 = needs an insider or some effort, 1 = rare. Impact:
5 = patient harm or full exposure of sensitive diagnoses, 1 = minor.
Impact takes the higher of the privacy rating and the patient-safety
rating, so a dose change is rated by harm to the patient and not only by
confidentiality.

Priority: address modification of prescriptions first. Eavesdropping
scores the same 20, but the two differ in what they can do to a patient:
exposure of a record cannot be undone, while a wrong dose can cause harm
within hours and is the only top-ranked attack with maximum
patient-safety impact. The insider who already holds months of
ciphertext also makes tampering practical (Task 4 shows that unkeyed
checks and transposition do not stop it). Masquerade as a doctor ranks
third because shared keys cannot prove who sent an order; replay and
denial of service tie at 12; traffic analysis is last at 8.

Limits of this ranking: the likelihood ratings are my judgement for this
scenario, not measured frequencies, so a different reviewer could
reasonably move neighbouring attacks by a place.

# Task 2 – Classical Ciphers and Cryptanalysis

Fictional clinical notes of 200, 1,000 and 10,000 letters (spaces and
punctuation removed) were encrypted with Caesar (shift 7), a random
monoalphabetic key, Vigenère (key HOSPITAL) and columnar transposition
(key MEDICINE, 8 columns). Each was decrypted correctly with its key
before any attack. Attacks use letter statistics learnt from
open-licence English texts, not from the notes.

**Table 3: Key spaces**

| **Cipher**             | **Key space**    | **Bits** |
|------------------------|------------------|----------|
| Caesar                 | 26 (25 useful)   | 4.7      |
| Monoalphabetic         | 26! ≈ 4.0 × 10²⁶ | 88.4     |
| Vigenère, 8-letter key | 26⁸ ≈ 2.1 × 10¹¹ | 37.6     |
| Columnar, 8 columns    | 8! = 40,320      | 15.3     |

**Table 4: Plaintext letters recovered**

| **Cipher**     | **Attack**                                      | **200 letters** | **1,000 letters** | **10,000 letters** | **Time at 10,000** |
|----------------|-------------------------------------------------|-----------------|-------------------|--------------------|--------------------|
| Caesar         | Chi-square on all 26 shifts                     | 100.0%          | 100.0%            | 100.0%             | 0.02 s             |
| Monoalphabetic | Hill climbing with quadgram scores              | 78.0%           | 100.0%            | 99.8%              | 0.32 s             |
| Vigenere       | IoC / Kasiski for length, chi-square per column | 100.0%          | 100.0%            | 100.0%             | 0.03 s             |
| Columnar       | Hill climbing over column orders (2–10 columns) | 100.0%          | 100.0%            | 100.0%             | 1.09 s             |

Index of coincidence: English text gives about 0.0682; monoalphabetic
and columnar ciphertexts keep this value because letters are only
relabelled or moved, while the Vigenère ciphertext falls to about
0.0422. Kasiski on the 1,000-letter Vigenère ciphertext found repeated
groups whose spacings were most often multiples of 4 and 8, pointing to
the true key length 8, and the column-wise attack recovered the key
HOSPITAL.

<img src="report_assets/media/image3.png"
style="width:6.4in;height:1.792in" />

Figure 3: Letter frequencies: English reference, monoalphabetic and
Vigenère ciphertext

Ranking by resistance (strongest first): 1) monoalphabetic – the only
scheme not fully recovered at 200 letters; its huge key space does not
help because letter patterns remain; 2) columnar transposition – needs a
language-model search, and only 2–10 columns were tried here, so longer
keys are untested; 3) Vigenère – falls to a short, standard statistical
attack; 4) Caesar – 25 trials. Ranks 2 and 3 both gave full recovery in
this test, so their order rests on attack effort and not on the recovery
figures.

Limits: one note per length was used, so the 200-letter result (78% for
monoalphabetic) is a single sample and could vary. Real notes are
shorter and less regular in some places and more repetitive in others
than the generated text.

# Task 3 – Hill Cipher on Digits and Letters (mod 36)

Alphabet: A–Z = 0–25 and 0–9 = 26–35. Spaces, hyphens and commas are not
in the alphabet, so they are dropped before encryption (PT-20481, AMOX
500MG becomes PT20481AMOX500MG) and messages are padded with X to a
multiple of 3.

Key K = \[\[3, 10, 20\], \[20, 9, 17\], \[9, 4, 19\]\]. Invertibility: K
has an inverse mod 36 exactly when gcd(det K, 36) = 1, that is, when det
K is divisible by neither 2 nor 3. det K = -1981, and -1981 mod 36 = 35,
which is odd and not a multiple of 3, so gcd = 1 and K is invertible.
det⁻¹ mod 36 = 35 because 35 × 35 = 1225 = 1 (mod 36).

Inverse: K⁻¹ = det⁻¹ × adj(K) mod 36, with adj(K) = \[\[103, -110,
-10\], \[-227, -123, 349\], \[-1, 78, -173\]\] (before reducing mod 36)
giving K⁻¹ = \[\[5, 2, 10\], \[11, 15, 11\], \[1, 30, 29\]\]. The
program checks K·K⁻¹ ≡ I (mod 36) and that all five messages decrypt
exactly.

**Table 5: Encrypted identifiers and dosages**

| **Message**               | **Prepared**          | **Ciphertext**        |
|---------------------------|-----------------------|-----------------------|
| PT-20481, AMOX 500MG      | PT20481AMOX500MGXX    | DLXOA27YD2GPCW0Y8H    |
| PT-31877, METF 850MG      | PT31877METF850MGXX    | X2GBD8LIZ55JRO9Y8H    |
| PT-40962, PARA 650MG      | PT40962PARA650MGXX    | HJZYLKSLYHUFRO9Y8H    |
| PT-55013, INSU 012IU      | PT55013INSU012IUXX    | 10I3R65JASKQR2D40Z    |
| PATIENT ID 7719 DOSE 20MG | PATIENTID7719DOSE20MG | 3L2AVLR9I7MGT3RGI04KA |

Known-plaintext attack: with three known plaintext blocks and their
ciphertext blocks forming 3×3 matrices P and C, C = K·P, so K = C·P⁻¹
(mod 36), which needs P invertible mod 36. Of the block triples from the
five messages, the first 60 tried gave an invertible P only at the last
one. Blocks used: \[\['PT2', 'DLX'\], \['OX5', '2GP'\], \['PT3',
'X2G'\]\]. Recovered key \[\[3, 10, 20\], \[20, 9, 17\], \[9, 4, 19\]\]
equals the original (checked in code). So three known blocks (nine
characters) destroy the Hill cipher, and clinic messages with fixed
headers supply them for free.

# Task 4 – Transposition of a Lab Table and Classical Checksums

A lab table of 22 rows (serial; patient; test; value) was joined with
“\|”, encrypted by columnar transposition (key LABRESULT) and decrypted
exactly. Two tampering tests were made without the key:

- Changed cell: one ciphertext digit was altered. Decryption raised no
  error, and the row 07;P1007;PLATELET;089 became 07;P1007;PLATELET;039.
  Not detected by transposition.

- Swapped rows: rows 3 and 10 were swapped. Decryption again raised no
  error. Not detected.

**Table 6: Classical checksums on the whole table**

| **Checksum (mod 97)** | **Original** | **After row swap** | **After changed cell** | **Detects swap?** | **Detects change?** |
|-----------------------|--------------|--------------------|------------------------|-------------------|---------------------|
| Simple character sum  | 46           | 46                 | 41                     | No (same value)   | Yes                 |
| Position-weighted sum | 20           | 50                 | 9                      | Yes               | Yes                 |

- Defeating the simple sum: swapping digits keeps the sum, so
  01;P1001;UREA;130 → 01;P1001;UREA;031 leaves the checksum unchanged
  (True).

- Defeating the weighted sum: for the value 130 in the first row, 13
  other three-digit values give the same row checksum, for example 181,
  211, 262, 343, 394. An attacker only needs to search for them.

- Defeating any unkeyed checksum: the method is public, so an attacker
  who can rewrite the message can recompute and replace the checksum.

Design: put a row number, a patient number and a sequence number inside
each row before encrypting, add a position-weighted checksum, and, for
dose changes, require a voice read-back. This catches accidental errors
and crude swaps, but a clever insider can still forge a value (above),
so it is error detection and not tamper-proofing.

# Task 5 – Encrypting a Medical Image

A 512 × 512 simulated chest-scan phantom (not a real patient) was
encrypted two ways: adding 93 to every intensity mod 256, and permuting
all pixel positions with a key-seeded permutation. Both decrypted to
exactly the original image.

<img src="report_assets/media/image4.png"
style="width:6.4in;height:3.98222in" />

Figure 4: Original, intensity shift and pixel permutation, with
histograms

**Table 7: Entropy and correlation**

| **Image**         | **Entropy (bits/pixel)** | **Neighbour-pixel correlation** |
|-------------------|--------------------------|---------------------------------|
| Original          | 5.5742                   | 0.9933                          |
| Intensity shift   | 5.5742                   | 0.9725                          |
| Pixel permutation | 5.5742                   | 0.0048                          |

Which leaks structure? The intensity shift leaks it: the outline of the
body, lungs and bones is still clearly visible, the histogram is only
moved sideways, and neighbouring pixels remain highly correlated (0.97).
The pixel permutation hides the picture (correlation near 0) but leaves
the histogram and entropy exactly unchanged, so an attacker still learns
the intensity statistics, and with a few known plaintext–ciphertext
pixel pairs can recover positions. Neither is secure; entropy alone is a
poor test, since both methods keep it at 5.57 bits. Rural clinics can
use the permutation only for low-sensitivity images and always together
with controlled access.

# Task 6 – Steganography in an Image and in a Text Circular

LSB embedding: a 102-character fictional report was written into the
least significant bit of the first pixels of the same 512 × 512 scan,
then extracted exactly. Capacity of the image is 32,764 bytes (one bit
per pixel); the report uses about 0.3% of the capacity. PSNR of the
stego image against the cover is 76.09 dB, far above the level where
change is visible.

<img src="report_assets/media/image5.png"
style="width:6in;height:2.13333in" />

Figure 5: Cover, stego image and changed bits

**Table 8: Random-bit LSB embedding at different loads**

| **Embedded share of image** | **PSNR (dB)** | **Chi-square p, whole image** | **Chi-square p, embedded region** |
|-----------------------------|---------------|-------------------------------|-----------------------------------|
| 0%                          | –             | 0.0                           | –                                 |
| 1%                          | 71.12         | 0.0                           | 0.9603                            |
| 25%                         | 57.17         | 0.0                           | 0.9945                            |
| 50%                         | 54.15         | 0.0                           | 1.0                               |
| 100%                        | 51.16         | 1.0                           | 1.0                               |

Detectability: the pairs-of-values chi-square test gives a p-value near
1 when pairs of intensity values are evened out, which signals
embedding. On the whole image the cover itself already gives p ≈ 0 and
stays 0 until the whole image is filled, so the test missed partial
embedding; applied only to the region where embedding is suspected it
gives p of 0.96 to 1.0 even at 1% load. A defender must therefore know
where to look. This simulated scan has large smooth areas, which makes
the test easier than for a noisy real scan.

**Table 9: Survival under JPEG compression**

| **JPEG quality** | **Bit error in the hidden report** | **Report recovered?** |
|------------------|------------------------------------|-----------------------|
| 100              | 9.1%                               | No                    |
| 95               | 49.5%                              | No                    |
| 75               | 49.1%                              | No                    |
| 50               | 42.7%                              | No                    |

LSB hiding fails under JPEG at every quality tested, including 100 (9.1%
of bits wrong, because JPEG rounds pixel values). Images carrying hidden
reports must be sent only in a lossless format.

Text circular: the hidden message “PT-20481 REVIEW” (120 bits) is
carried in the gaps between words of an ordinary circular: one space is
0 and two spaces are 1. The circular offers 287 gap bits and the message
was extracted exactly. The hidden bits are lost if the text is
reformatted (extra spaces collapse, as in many e-mail and word-processor
settings), and the doubled spaces can be noticed by anyone who looks.

# Task 7 – Access Control, Final Ranking and Recommended Design

Bell-LaPadula rules: a subject may read an object only if the subject’s
level is at least the object’s and its compartments include all of the
object’s (no read up); it may write only if the object’s label dominates
the subject’s (no write down). Levels: Top Secret (Director), Secret
(specialists), Confidential (nurses, lab staff), Restricted (billing),
Public (patients). Compartments: GEN, PSY, HIV, LAB, BILL.

**Table 10: 17 access requests decided by the program**

| **Subject**  | **Op** | **Object**        | **Case**    | **Decision** | **Reason**                                                                |
|--------------|--------|-------------------|-------------|--------------|---------------------------------------------------------------------------|
| Director     | read   | HIV result        | \-          | ALLOW        | Subject dominates object                                                  |
| Psychiatrist | read   | Psychiatry note   | \-          | ALLOW        | Subject dominates object                                                  |
| Physician    | read   | Psychiatry note   | \-          | DENY         | Fails: no read up / compartment missing                                   |
| Physician    | read   | Prescription      | \-          | ALLOW        | Subject dominates object                                                  |
| Nurse        | read   | Discharge summary | \-          | DENY         | Fails: no read up / compartment missing                                   |
| Nurse        | read   | Lab report        | \-          | ALLOW        | Subject dominates object                                                  |
| Lab staff    | read   | Prescription      | \-          | DENY         | Fails: no read up / compartment missing                                   |
| Lab staff    | write  | HIV result        | \-          | ALLOW        | Object dominates subject                                                  |
| Billing      | read   | Lab report        | \-          | DENY         | Fails: no read up / compartment missing                                   |
| Billing      | read   | Invoice           | \-          | ALLOW        | Subject dominates object                                                  |
| Physician    | write  | Health leaflet    | \-          | DENY         | Fails: no write down                                                      |
| Patient      | read   | Health leaflet    | \-          | ALLOW        | Subject dominates object                                                  |
| Patient      | write  | Prescription      | \-          | ALLOW        | Object dominates subject                                                  |
| Physician    | read   | HIV result        | break-glass | ALLOW        | Emergency override: read only, time limited, logged, reviewed by Director |
| Billing      | read   | HIV result        | break-glass | DENY         | Override never allows this                                                |
| Director     | write  | Discharge summary | declassify  | ALLOW        | Trusted subject may lower a label; reason logged                          |
| Nurse        | write  | Discharge summary | declassify  | DENY         | Only the trusted subject may declassify                                   |

- Declassification is allowed only to the trusted subject (the
  Director), with the reason logged; others are refused.

- Break-glass lets a physician or nurse read a sensitive result in an
  emergency only: read-only, time-limited, logged and reviewed by the
  Director. It never opens billing staff or write access.

- Weakness of Bell-LaPadula: it protects confidentiality but not
  integrity. A Public patient may write up into a prescription (row 13
  is ALLOW), which is dangerous. Add an integrity rule (Biba): a
  lower-integrity subject may not write to a higher-integrity record,
  with only the physician allowed to change prescriptions.

Ranking of the six attacks: see Table 2 (modification 20, eavesdropping
20, masquerade 15, replay 12, denial of service 12, traffic analysis 8).

## Recommended final design

- Confidentiality: encrypt sensitive fields with a Vigenère-type cipher
  under a long random key used once per message (a one-time pad is the
  only classical scheme with perfect secrecy, but only if the key is as
  long as the message, random and never reused). Paper key pads can be
  issued to the 25 clinics. This was reasoned, not tested here.

- No fixed headers: remove or randomise “PATIENT ID”, “DIAGNOSIS” and
  similar openings, and add random padding.

- Integrity: sequence number, patient number and a position-weighted
  checksum inside the plaintext, plus voice read-back for doses and any
  change to a prescription.

- Access: Bell-LaPadula with compartments, Biba-style write rule,
  break-glass with audit and review.

- Images: send images with hidden reports in a lossless format only, and
  treat the hidden report as obscurity, not encryption.

- Operations: rotate keys every month and after any suspected leak, and
  keep logs.

## Security goals classical techniques cannot meet

- Strong confidentiality at scale (without one-time pads, every cipher
  here broke; one-time pads need key distribution that does not scale).

- Tamper-proof integrity and authentication: an unkeyed checksum can be
  forged (Task 4) and a shared key cannot show who sent an order.

- Non-repudiation: shared keys cannot prove which clinic or doctor sent
  a message.

- Replay protection and availability: sequence numbers help only against
  careless replay, and nothing here stops denial of service.

- Safe key distribution to 25 clinics.

In a real deployment these goals need modern cryptography (for example
authenticated encryption and digital signatures); that is outside the
stated constraint of this assignment.

# Task 8 – Design Challenge: Re-evaluation After the Insider Leak

Situation: months of ciphertext under one key, with many messages
starting with PATIENT ID, DIAGNOSIS or PRESCRIPTION. To test this, 300
fictional messages were encrypted under the same Vigenère key restarting
at each message, for key lengths 8, 12 and 30.

**Table 11: Same-key depth attack**

| **Key length** | **Key letters given by one known header (crib)** | **Key letters recovered from 300 messages (no crib)** |
|----------------|--------------------------------------------------|-------------------------------------------------------|
| 8              | 8                                                | 8 of 8                                                |
| 12             | 9                                                | 12 of 12                                              |
| 30             | 9                                                | 30 of 30                                              |

- Predictable headers give the first 8 or 9 key letters at once, since
  ciphertext minus known plaintext equals the key.

- With hundreds of messages, every key position can be treated as a
  separate Caesar cipher over many letters, so even a 30-letter key was
  fully recovered.

- The Hill cipher falls to nine known characters (Task 3), and the
  monoalphabetic cipher falls to the letter statistics of long notes
  (Task 2). Changing only the key does not help because the headers are
  fixed.

Re-evaluated design: (1) treat all past traffic under the exposed key as
compromised and change keys at once; (2) use a fresh key per message
(one-time pad sheets) so that no two messages share key material, and
add padding and random openings; (3) hide the report in images only with
lossless transport and treat it as a second layer, since JPEG destroyed
it (Task 6) and the chi-square test can reveal it; (4) keep integrity by
sequence number and read-back, as forged checksums are easy (Task 4);
(5) keep Bell-LaPadula with the Biba write rule. The remaining weakness
is key distribution and the missing integrity and signatures described
in Task 7.

# Conclusion

The experiments show that every classical cipher tested was broken on
realistic text, that integrity cannot be achieved with unkeyed
checksums, and that image hiding is fragile under compression. Access
control with compartments is the strongest part of the design, once an
integrity rule is added. For real patient data, modern cryptography is
needed.

# Appendix – Key Code (complete programs are in the task folders)

## Hill inverse mod 36 (Task 3)

def det3(M): return
int(M\[0\]\[0\]\*(M\[1\]\[1\]\*M\[2\]\[2\]-M\[1\]\[2\]\*M\[2\]\[1\])-M\[0\]\[1\]\*(M\[1\]\[0\]\*M\[2\]\[2\]-M\[1\]\[2\]\*M\[2\]\[0\])+M\[0\]\[2\]\*(M\[1\]\[0\]\*M\[2\]\[1\]-M\[1\]\[1\]\*M\[2\]\[0\]))  
def adj(M):  
return np.array(\[\[((-1)\*\*(i+j))\*int(M\[(j+1)%3 if False else
0\]\[0\]) if False else 0 for j in range(3)\] for i in range(3)\])  
def adjugate(M):  
C=np.zeros((3,3),int)  
for i in range(3):  
for j in range(3):  
m=np.delete(np.delete(M,i,0),j,1);
C\[i,j\]=(-1)\*\*(i+j)\*int(m\[0,0\]\*m\[1,1\]-m\[0,1\]\*m\[1,0\])  
return C.T  
def inv(M): d=det3(M)%36; return (pow(d,-1,36)\*adjugate(M))%36

## LSB embedding and extraction (Task 6)

def bits(b): return np.unpackbits(np.frombuffer(b,np.uint8))  
def embed(x,payload):  
b=bits(len(payload).to_bytes(4,'big')+payload); f=x.ravel().copy();
f\[:b.size\]=(f\[:b.size\]&254)\|b; return f.reshape(x.shape)  
def extract(x):  
f=x.ravel()&1; n=int.from_bytes(np.packbits(f\[:32\]).tobytes(),'big');
return np.packbits(f\[32:32+8\*n\]).tobytes()

## Bell-LaPadula decision (Task 7)

def dom(a,b): return L\[a\[0\]\]\>=L\[b\[0\]\] and a\[1\]\>=b\[1\]  
def decide(s,op,o,ctx=None):  
su,ob=S\[s\],O\[o\]  
if ctx=='break-glass':  
ok=op=='read' and s in('Physician','Nurse')  
return ok,'Emergency override: read only, time limited, logged, reviewed
by Director' if ok else 'Override never allows this'  
if ctx=='declassify':  
return (s=='Director','Trusted subject may lower a label; reason logged'
if s=='Director' else 'Only the trusted subject may declassify')  
if op=='read': return (dom(su,ob), 'Subject dominates object' if
dom(su,ob) else 'Fails: no read up / compartment missing')  
return (dom(ob,su), 'Object dominates subject' if dom(ob,su) else
'Fails: no write down')
