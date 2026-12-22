"""
AES-ECB Mode Vulnerability Detector.
Identifies ciphertexts encrypted under Electronic Codebook (ECB) mode by
detecting duplicate 16-byte blocks caused by deterministic encryption.
"""


def detect_ecb_mode(hex_ciphertext: str, block_size: int = 16) -> dict:
    """Analyzes a hex-encoded ciphertext for repeated fixed-size blocks."""
    raw_bytes = bytes.fromhex(hex_ciphertext.strip())
    if len(raw_bytes) % block_size != 0:
        raise ValueError(f"Ciphertext length ({len(raw_bytes)}) is not a multiple of {block_size} bytes.")

    blocks = [
        raw_bytes[i : i + block_size]
        for i in range(0, len(raw_bytes), block_size)
    ]
    total_blocks = len(blocks)
    unique_blocks = len(set(blocks))
    duplicate_count = total_blocks - unique_blocks

    return {
        "is_ecb_likely": duplicate_count > 0,
        "total_blocks": total_blocks,
        "unique_blocks": unique_blocks,
        "duplicate_blocks": duplicate_count,
    }


if __name__ == "__main__":
    samples = {
        "Sample 1 (Randomized / CBC-like)": (
            "8a91f4c2b03e7d1955a1c8e4029b7f31"
            "4e12d9c087a6b5f31190e8d7c6b5a493"
            "7c8d9e0f1a2b3c4d5e6f708192a3b4c5"
        ),
        "Sample 2 (Deterministic / ECB-like)": (
            "00112233445566778899aabbccddeeff"
            "ffeeddccbbaa99887766554433221100"
            "00112233445566778899aabbccddeeff"
        ),
    }

    for label, ciphertext in samples.items():
        report = detect_ecb_mode(ciphertext)
        print(f"--- {label} ---")
        print(f"[+] ECB Detected     : {report['is_ecb_likely']}")
        print(f"[+] Total Blocks     : {report['total_blocks']}")
        print(f"[+] Duplicate Blocks : {report['duplicate_blocks']}\n")
