# CSA5103 Assignment 5 (CO4 Part II): Implement, Test, Attack and Harden

| Field | Details |
|---|---|
| Name | Saai Vardhan D |
| Register number | 192525205 |
| Course | CSA5103 Cryptography and Network Security |
| Slot | C |

Lab code for your own machine only, with test keys and data.

## Environment
Linux (or WSL), Python 3.12, OpenSSL 3, and `pip install -r requirements.txt`

## How to run
Everything: `sh run_all.sh`. One task: `sh TaskNN/run.sh`. Task 4 opens servers on 127.0.0.1 only.

| Folder | Task | Command |
|---|---|---|
| Task01 | PGP-style mail engine | sh Task01/run.sh |
| Task02 | S/MIME vs PGP | sh Task02/run.sh |
| Task03 | ESP, anti-replay, tamper | sh Task03/run.sh |
| Task04 | HTTPS, mTLS, downgrade | sh Task04/run.sh |
| Task05 | SPF, DKIM, DMARC | sh Task05/run.sh |
| Task06 | Key management at scale | sh Task06/run.sh |

## Using the mail tool directly
    cd Task01
    python3 mailtool.py keygen alice
    python3 mailtool.py keygen bob
    python3 mailtool.py send -s alice -r bob message.txt out.asc
    python3 mailtool.py receive -u bob -t alice out.asc

Private keys are written to Task01/work and are excluded by .gitignore.
