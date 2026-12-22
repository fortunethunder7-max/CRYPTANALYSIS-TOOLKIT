"""
Repeating-Key XOR Cryptanalysis.
Uses normalized Hamming distance to find key size and byte frequency scoring
to break each transposed single-byte XOR block.
"""

ENGLISH_BYTE_WEIGHTS = {
    ord(" "): 15.0, ord("e"): 12.7, ord("t"): 9.1, ord("a"): 8.2,
    ord("o"): 7.5, ord("i"): 7.0, ord("n"): 6.7, ord("s"): 6.3,
    ord("h"): 6.1, ord("r"): 6.0, ord("d"): 4.3, ord("l"): 4.0,
    ord("u"): 2.8, ord("c"): 2.8, ord("m"): 2.4, ord("w"): 2.4,
}


def hamming_distance(b1: bytes, b2: bytes) -> int:
    """Calculates the bitwise Hamming distance (differing bits) between two byte strings."""
    return sum(bin(x ^ y).count("1") for x, y in zip(b1, b2))


def score_english_bytes(data: bytes) -> float:
    """Scores a byte sequence based on expected English ASCII character frequencies."""
    score = 0.0
    for byte in data.lower():
        if byte in ENGLISH_BYTE_WEIGHTS:
            score += ENGLISH_BYTE_WEIGHTS[byte]
        elif 32 <= byte <= 126:
            score += 0.5
        else:
            score -= 10.0
    return score


def crack_single_byte_xor(block: bytes) -> int:
    """Finds the single byte key (0-255) that produces the highest English score."""
    best_key = 0
    best_score = float("-inf")

    for candidate_key in range(256):
        decrypted = bytes(b ^ candidate_key for b in block)
        score = score_english_bytes(decrypted)
        if score > best_score:
            best_score = score
            best_key = candidate_key

    return best_key


def break_repeating_key_xor(ciphertext: bytes, max_keysize: int = 20) -> tuple[bytes, bytes]:
    """Estimates key size via normalized Hamming distance and recovers the XOR key."""
    candidates = []
    upper_bound = min(max_keysize + 1, len(ciphertext) // 4)

    for size in range(2, upper_bound):
        num_blocks = len(ciphertext) // size
        blocks = [ciphertext[i * size : (i + 1) * size] for i in range(num_blocks)]
        distances = [
            hamming_distance(blocks[i], blocks[i + 1]) / size
            for i in range(len(blocks) - 1)
        ]
        candidates.append((sum(distances) / len(distances), size))

    candidates.sort()

    best_score = float("-inf")
    best_result = (b"", b"")

    for _, size in candidates[:5]:
        key = bytes(crack_single_byte_xor(ciphertext[i::size]) for i in range(size))
        plaintext = bytes(ciphertext[i] ^ key[i % len(key)] for i in range(len(ciphertext)))
        # Apply a small complexity penalty to prevent overfitting on multiples of the key size
        adjusted_score = score_english_bytes(plaintext) - (size * 8.0)

        if adjusted_score > best_score:
            best_score = adjusted_score
            best_result = (key, plaintext)

    return best_result


if __name__ == "__main__":
    secret_message = (
        b"Repeating-key XOR is vulnerable because identical key bytes encrypt "
        b"bytes at fixed intervals, reducing the problem to single-byte XOR."
    )
    secret_key = b"ICE"
    encrypted = bytes(
        secret_message[i] ^ secret_key[i % len(secret_key)]
        for i in range(len(secret_message))
    )

    recovered_key, recovered_plaintext = break_repeating_key_xor(encrypted)
    print(f"[+] Ciphertext (Hex)     : {encrypted[:32].hex()}...")
    print(f"[+] Recovered Key Bytes  : {recovered_key}")
    print(f"[+] Decrypted Plaintext  : {recovered_plaintext.decode('utf-8')}")
