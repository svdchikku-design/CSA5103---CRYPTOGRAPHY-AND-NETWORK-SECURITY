# CSA5103 – Cryptography and Network Security – Assignment 1 (CO1)

Evaluate, Design and Defend a Secure Patient-Record Exchange Strategy for a Multi-Hospital Healthcare Network

| | |
|---|---|
| **Name** | Saai Vardhan D |
| **Register Number** | 192525205 |
| **Course** | CSA5103 – Cryptography and Network Security (Slot C) |
| **Faculty** | Karthikeyan C |
| **Report** | [REPORT.md](REPORT.md) (also submitted as a Word document) |

## Environment used

| Item | Value |
|---|---|
| Machine for the runs in `outputs/` | Cloud Linux sandbox |
| OS | Ubuntu 24 |
| Python | 3.12.3 |
| Libraries | NumPy 2.5.4, SciPy 1.18.1, OpenCV 5.0.0, Matplotlib 3.11.2 |
| Data | Fictional clinical text and a simulated scan; no real patient data |

Install the libraries:

    pip install -r requirements.txt

## Repository layout and how to run each task

| Folder | Task | Command |
|---|---|---|
| `Task01/` | Threats, attacks and risk ranking | `sh Task01/run.sh` |
| `Task02/` | Classical ciphers and cryptanalysis | `sh Task02/run.sh` |
| `Task03/` | Hill cipher mod 36 and known-plaintext attack | `sh Task03/run.sh` |
| `Task04/` | Transposition of a lab table and checksums | `sh Task04/run.sh` |
| `Task05/` | Image encryption (shift and permutation) | `sh Task05/run.sh` |
| `Task06/` | Steganography (LSB and text circular) | `sh Task06/run.sh` |
| `Task07/` | Access control, final ranking and design | `sh Task07/run.sh` |
| `Task08/` | Design challenge re-evaluation | `sh Task08/run.sh` |

`common/common.py` holds the ciphers, the fictional note generator and the simulated scan. Each task writes to its own `outputs/` folder.

## Notes
Tasks 2 to 8 follow the requirement bullets of the assignment overview. Classical ciphers here are for study only and must not protect real patient data.
