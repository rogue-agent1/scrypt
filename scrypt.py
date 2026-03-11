#!/usr/bin/env python3
"""scrypt key derivation function — memory-hard password hashing.

One file. Zero deps. Does one thing well.

Implements scrypt (Percival 2009) using PBKDF2-HMAC-SHA256 and Salsa20/8 core.
Memory-hardness makes GPU/ASIC attacks expensive.
"""
import hashlib, hmac, struct, sys, os

def _pbkdf2_sha256(password, salt, iterations, dklen):
    """PBKDF2 with HMAC-SHA256."""
    if isinstance(password, str): password = password.encode()
    if isinstance(salt, str): salt = salt.encode()
    blocks = (dklen + 31) // 32
    dk = b''
    for i in range(1, blocks + 1):
        u = hmac.new(password, salt + struct.pack('>I', i), hashlib.sha256).digest()
        result = u
        for _ in range(iterations - 1):
            u = hmac.new(password, u, hashlib.sha256).digest()
            result = bytes(a ^ b for a, b in zip(result, u))
        dk += result
    return dk[:dklen]

def _salsa20_8_core(b):
    """Salsa20/8 core on 16 uint32s."""
    x = list(struct.unpack('<16I', b))
    z = list(x)
    def R(a, b): return ((a << b) | (a >> (32 - b))) & 0xFFFFFFFF
    for _ in range(4):  # 8 rounds = 4 double-rounds
        z[ 4] ^= R(z[ 0]+z[12] & 0xFFFFFFFF, 7); z[ 8] ^= R(z[ 4]+z[ 0] & 0xFFFFFFFF, 9)
        z[12] ^= R(z[ 8]+z[ 4] & 0xFFFFFFFF,13); z[ 0] ^= R(z[12]+z[ 8] & 0xFFFFFFFF,18)
        z[ 9] ^= R(z[ 5]+z[ 1] & 0xFFFFFFFF, 7); z[13] ^= R(z[ 9]+z[ 5] & 0xFFFFFFFF, 9)
        z[ 1] ^= R(z[13]+z[ 9] & 0xFFFFFFFF,13); z[ 5] ^= R(z[ 1]+z[13] & 0xFFFFFFFF,18)
        z[14] ^= R(z[10]+z[ 6] & 0xFFFFFFFF, 7); z[ 2] ^= R(z[14]+z[10] & 0xFFFFFFFF, 9)
        z[ 6] ^= R(z[ 2]+z[14] & 0xFFFFFFFF,13); z[10] ^= R(z[ 6]+z[ 2] & 0xFFFFFFFF,18)
        z[ 3] ^= R(z[15]+z[11] & 0xFFFFFFFF, 7); z[ 7] ^= R(z[ 3]+z[15] & 0xFFFFFFFF, 9)
        z[11] ^= R(z[ 7]+z[ 3] & 0xFFFFFFFF,13); z[15] ^= R(z[11]+z[ 7] & 0xFFFFFFFF,18)
        z[ 1] ^= R(z[ 0]+z[ 3] & 0xFFFFFFFF, 7); z[ 2] ^= R(z[ 1]+z[ 0] & 0xFFFFFFFF, 9)
        z[ 3] ^= R(z[ 2]+z[ 1] & 0xFFFFFFFF,13); z[ 0] ^= R(z[ 3]+z[ 2] & 0xFFFFFFFF,18)
        z[ 6] ^= R(z[ 5]+z[ 4] & 0xFFFFFFFF, 7); z[ 7] ^= R(z[ 6]+z[ 5] & 0xFFFFFFFF, 9)
        z[ 4] ^= R(z[ 7]+z[ 6] & 0xFFFFFFFF,13); z[ 5] ^= R(z[ 4]+z[ 7] & 0xFFFFFFFF,18)
        z[11] ^= R(z[10]+z[ 9] & 0xFFFFFFFF, 7); z[ 8] ^= R(z[11]+z[10] & 0xFFFFFFFF, 9)
        z[ 9] ^= R(z[ 8]+z[11] & 0xFFFFFFFF,13); z[10] ^= R(z[ 9]+z[ 8] & 0xFFFFFFFF,18)
        z[12] ^= R(z[15]+z[14] & 0xFFFFFFFF, 7); z[13] ^= R(z[12]+z[15] & 0xFFFFFFFF, 9)
        z[14] ^= R(z[13]+z[12] & 0xFFFFFFFF,13); z[15] ^= R(z[14]+z[13] & 0xFFFFFFFF,18)
    return struct.pack('<16I', *((x[i]+z[i]) & 0xFFFFFFFF for i in range(16)))

def _blockmix(b, r):
    """scryptBlockMix."""
    block_size = 128 * r
    chunks = [b[i*64:(i+1)*64] for i in range(2*r)]
    x = chunks[-1]
    even, odd = [], []
    for i, chunk in enumerate(chunks):
        x = _salsa20_8_core(bytes(a ^ b for a, b in zip(x, chunk)))
        (even if i % 2 == 0 else odd).append(x)
    return b''.join(even + odd)

def _romix(b, n):
    """scryptROMix — sequential memory-hard."""
    r = len(b) // 128
    v = []
    x = b
    for i in range(n):
        v.append(x)
        x = _blockmix(x, r)
    for i in range(n):
        j = struct.unpack_from('<I', x, (2*r - 1) * 64)[0] % n
        x = _blockmix(bytes(a ^ b for a, b in zip(x, v[j])), r)
    return x

def scrypt(password, salt, n=1024, r=1, p=1, dklen=32):
    """Derive key using scrypt."""
    if isinstance(password, str): password = password.encode()
    if isinstance(salt, str): salt = salt.encode()
    b = _pbkdf2_sha256(password, salt, 1, 128 * r * p)
    blocks = [b[i*128*r:(i+1)*128*r] for i in range(p)]
    mixed = b''.join(_romix(block, n) for block in blocks)
    return _pbkdf2_sha256(password, mixed, 1, dklen)

def main():
    import time
    print("scrypt Key Derivation\n")
    # Test vector from RFC 7914
    t0 = time.perf_counter()
    dk = scrypt("password", "NaCl", n=1024, r=8, p=16, dklen=64)
    dt = time.perf_counter() - t0
    print(f"scrypt('password', 'NaCl', N=1024, r=8, p=16):")
    print(f"  {dk.hex()}")
    print(f"  Time: {dt:.2f}s")
    # Quick test
    t0 = time.perf_counter()
    dk2 = scrypt("hello", "world", n=256, r=1, p=1)
    dt = time.perf_counter() - t0
    print(f"\nscrypt('hello', 'world', N=256): {dk2.hex()[:32]}...")
    print(f"  Time: {dt:.3f}s")

if __name__ == "__main__":
    main()
