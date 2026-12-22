"""
Vigenere Cipher Cryptanalysis using Index of Coincidence (IoC)
and column-wise Chi-squared frequency analysis.
"""

from collections import Counter
from frequency_analysis import solve_caesar


def index_of_coincidence(text: str) -> float:
    """Computes the Index of Coincidence for alphabetic characters in `text`."""
    letters = [c.upper() for c in text if c.isalpha()]
    n = len(letters)
    if n <= 1:
        return 0.0

    counts = Counter(letters)
    numerator = sum(count * (count - 1) for count in counts.values())
    return numerator / (n * (n - 1))


def estimate_key_length(ciphertext: str, max_len: int = 12, ioc_threshold: float = 0.060) -> int:
    """Estimates the Vigenere key length by finding where column IoC approaches English (~0.0667)."""
    letters = [c.upper() for c in ciphertext if c.isalpha()]
    best_len = 1
    best_ioc = 0.0

    for key_len in range(1, max_len + 1):
        column_iocs = [
            index_of_coincidence("".join(letters[i::key_len]))
            for i in range(key_len)
        ]
        avg_ioc = sum(column_iocs) / len(column_iocs)

        if avg_ioc > ioc_threshold:
            return key_len
        if avg_ioc > best_ioc:
            best_ioc = avg_ioc
            best_len = key_len

    return best_len


def break_vigenere(ciphertext: str, max_len: int = 12) -> tuple[str, str]:
    """Recovers the Vigenere keyword and decrypts the ciphertext."""
    key_len = estimate_key_length(ciphertext, max_len)
    letters = [c.upper() for c in ciphertext if c.isalpha()]

    recovered_key = []
    for i in range(key_len):
        column = "".join(letters[i::key_len])
        shift, _, _ = solve_caesar(column)
        recovered_key.append(chr(ord("A") + shift))

    key_str = "".join(recovered_key)

    plaintext = []
    key_index = 0
    for char in ciphertext:
        if char.isalpha():
            shift = ord(key_str[key_index % key_len]) - ord("A")
            base = ord("A") if char.isupper() else ord("a")
            plaintext.append(chr((ord(char) - base - shift) % 26 + base))
            key_index += 1
        else:
            plaintext.append(char)

    return key_str, "".join(plaintext)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Helper function to generate test ciphertext."""
    ciphertext = []
    key_index = 0
    for char in plaintext:
        if char.isalpha():
            shift = ord(key[key_index % len(key)].upper()) - ord("A")
            base = ord("A") if char.isupper() else ord("a")
            ciphertext.append(chr((ord(char) - base + shift) % 26 + base))
            key_index += 1
        else:
            ciphertext.append(char)
    return "".join(ciphertext)


if __name__ == "__main__":
    original_text = (
        "Cryptanalysis relies on statistical patterns in language. Even when a "
        "polyalphabetic cipher masks single-letter frequencies, the Index of "
        "Coincidence reveals the repeating period of the secret key."
    )
    sample_ciphertext = vigenere_encrypt(original_text, "KEY")

    key, decrypted = break_vigenere(sample_ciphertext)
    print(f"[+] Estimated Key Length : {len(key)}")
    print(f"[+] Recovered Keyword    : {key}")
    print(f"[+] Decrypted Plaintext  : {decrypted}")
