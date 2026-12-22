# Cryptanalysis Toolkit

A collection of pure-Python cryptanalysis implementations demonstrating statistical, bitwise, and block-level attacks against classical and misconfigured modern cryptographic schemes.

## Repository Structure

* `classical_ciphers/frequency_analysis.py` — Breaks monoalphabetic shift ciphers using Chi-squared frequency analysis against standard English letter distributions.
* `classical_ciphers/vigenere_kasiski.py` — Determines Vigenère cipher key lengths via the Index of Coincidence (IoC) and recovers the key column-by-column.
* `xor_and_stream/repeating_key_xor.py` — Recovers repeating-key XOR keys using normalized Hamming distance for key-size estimation and single-byte XOR frequency scoring.
* `modern_weaknesses/ecb_mode_detection.py` — Detects deterministic AES-ECB encryption by identifying identical 16-byte ciphertext blocks.

## Quick Start

Requires **Python 3.8+**. No external dependencies are required.

```bash
python classical_ciphers/frequency_analysis.py
python classical_ciphers/vigenere_kasiski.py
python xor_and_stream/repeating_key_xor.py
python modern_weaknesses/ecb_mode_detection.py
```

## Security Mitigations

* **Substitution & Polyalphabetic Ciphers:** Replace classical letter-substitution schemes with modern authenticated encryption (e.g., AES-GCM or ChaCha20-Poly1305).
* **Repeating-Key XOR:** Never reuse a static key stream; generate cryptographically secure random nonces/IVs per message.
* **ECB Mode:** Avoid Electronic Codebook (ECB) mode for multi-block data; use randomized modes like GCM or CBC with unpredictable initialization vectors.
* `notebooks/cryptanalysis_experiments.ipynb` — Interactive, reproducible Jupyter Notebook demonstrating $\chi^2$ distributions, Index of Coincidence spikes, Hamming distance curves, and ECB block-collision experiments.
