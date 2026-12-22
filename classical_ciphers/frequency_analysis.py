"""
Frequency Analysis Solver for Monoalphabetic Shift Ciphers.
Uses Chi-squared statistical testing against standard English letter frequencies.
"""

from collections import Counter

ENGLISH_FREQ = {
    "E": 12.70, "T": 9.06, "A": 8.17, "O": 7.51, "I": 6.97, "N": 6.75,
    "S": 6.33, "H": 6.09, "R": 5.99, "D": 4.25, "L": 4.03, "C": 2.78,
    "U": 2.76, "M": 2.41, "W": 2.36, "F": 2.23, "G": 2.02, "Y": 1.97,
    "P": 1.93, "B": 1.29, "V": 0.98, "K": 0.77, "J": 0.15, "X": 0.15,
    "Q": 0.10, "Z": 0.07,
}


def chi_squared_score(text: str) -> float:
    """Calculates how closely the letter distribution of `text` matches English."""
    letters = [c.upper() for c in text if c.isalpha()]
    if not letters:
        return float("inf")

    total = len(letters)
    counts = Counter(letters)
    score = 0.0

    for letter, expected_pct in ENGLISH_FREQ.items():
        observed = counts.get(letter, 0)
        expected = total * (expected_pct / 100.0)
        score += ((observed - expected) ** 2) / expected

    return score


def decrypt_caesar(ciphertext: str, shift: int) -> str:
    """Shifts alphabetic characters backward by `shift` positions."""
    result = []
    for char in ciphertext:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base - shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


def solve_caesar(ciphertext: str) -> tuple[int, str, float]:
    """Finds the most likely shift key and returns (shift, plaintext, score)."""
    best_shift = 0
    best_score = float("inf")
    best_plaintext = ""

    for shift in range(26):
        candidate = decrypt_caesar(ciphertext, shift)
        score = chi_squared_score(candidate)
        if score < best_score:
            best_score = score
            best_shift = shift
            best_plaintext = candidate

    return best_shift, best_plaintext, best_score


if __name__ == "__main__":
    sample_ciphertext = (
        "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj. "
        "Fubswdqdobvlv lv wkh vwxeb ri dqdobclqj lqirupdwlrq vbvwhpv."
    )
    key, plaintext, score = solve_caesar(sample_ciphertext)
    print(f"[+] Recovered Shift Key : {key}")
    print(f"[+] Chi-Squared Score   : {score:.2f}")
    print(f"[+] Decrypted Plaintext : {plaintext}")
