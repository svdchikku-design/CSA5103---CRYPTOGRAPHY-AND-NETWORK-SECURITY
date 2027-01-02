# CSA5103 Assignment 2: Public-Key and Hybrid Cryptography

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |

Educational code with test data only.

## Environment
Python 3, numpy, matplotlib, Pillow, and cryptography 47 or newer (needed for ML-KEM and ML-DSA):
`pip install -r requirements.txt`

## How to run
Everything: `sh run_all.sh` (a few minutes). One question: `sh TaskNN/run.sh`.

| Folder | Question | Command |
|---|---|---|
| Task01 | Q1 symmetric ciphers and modes | sh Task01/run.sh |
| Task02 | Q2 number theory and primes | sh Task02/run.sh |
| Task03 | Q3 RSA attacks and OAEP | sh Task03/run.sh |
| Task04 | Q4 Diffie-Hellman and MITM | sh Task04/run.sh |
| Task05 | Q5 ECC comparison | sh Task05/run.sh |
| Task06 | Q6 signatures, hybrid, quantum | sh Task06/run.sh |
| Task07 | Q7 redesign and validation | sh Task07/run.sh |

Raw data is in the CSV files and output.txt under each outputs folder. Timings, and some keys and primes, differ between runs.
