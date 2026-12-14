# ElGamal Cryptosystem Laboratory

An interactive Streamlit teaching application for exploring textbook ElGamal public-key encryption over a finite multiplicative group modulo a prime.

## Features

- Overview of the ElGamal equations and workflow.
- Key-pair generation with visible public/private values.
- Published 2048-bit MODP Group 14 parameter set and a deliberately small teaching mode.
- UTF-8 text encryption and decryption using integer blocks.
- Downloadable JSON ciphertext representation.
- Step-by-step integer encryption/decryption trace.
- Square-and-multiply trace with an interactive Plotly visualization.
- Demonstration that fresh randomness produces different ciphertexts for the same plaintext.
- Security notes, limitations, and classroom exercises.

## Installation

Use Python 3.10 or later.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

## Run

```bash
streamlit run app.py
```

Streamlit will print a local URL, usually `http://localhost:8501`.

## Mathematical model

Choose a prime modulus `p`, a generator `g`, and private exponent `x`. The public value is:

```text
y = g^x mod p
```

For a non-zero message element `m` and fresh ephemeral exponent `k`:

```text
c1 = g^k mod p
c2 = m * y^k mod p
```

The receiver calculates:

```text
s = c1^x mod p
m = c2 * inverse(s) mod p
```

Since `c1^x = (g^k)^x = (g^x)^k = y^k (mod p)`, the receiver reconstructs and removes the same multiplicative factor.

## Important security notice

This is a **textbook educational demonstration**, not production cryptography. Textbook ElGamal is malleable and does not authenticate ciphertexts. The text-block encoding is instructional, not a standardized encoding scheme. The small teaching group is insecure. Do not use this code to protect real data or deploy it as a messaging system. Use established, reviewed cryptographic protocols and authenticated encryption in real applications.

## Repository contents

- `app.py` — complete Streamlit application.
- `requirements.txt` — Python dependencies.
- `README.md` — setup and usage guide.
- `ElGamal_Cryptosystem_Lab_Documentation.docx` — detailed application and functionality guide.

## Suggested learning activities

1. Generate multiple key pairs and compare public/private values.
2. Encrypt the same integer repeatedly and observe probabilistic ciphertexts.
3. Follow the shared-secret calculation through encryption and decryption.
4. Inspect square-and-multiply and its accumulator visualization.
5. Discuss why confidentiality alone is not enough without integrity/authentication.
