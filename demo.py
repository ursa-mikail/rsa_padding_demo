#!/usr/bin/env python3
"""
RSA Padding Lab
===============
Walks through RSA padding from worst to best, and implements the OAEP
construction from the diagram (Bellare-Rogaway 1994) from scratch.

  1. Textbook RSA          (no padding)      -> deterministic + malleable
  2. PKCS#1 v1.5 encryption                  -> randomized, but oracle-attackable
  3. OAEP, from scratch    (matches diagram) -> G(r), H(X), X||Y
  4. OAEP, PKCS#1 v2.2     (library)         -> what you should actually use
  5. Signatures: v1.5 vs PSS                 -> the padding the article omits

Run:  pip install cryptography && python demo.py
"""
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# ---------------------------------------------------------------- helpers
def banner(title):
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")

def i2b(x, n):
    return x.to_bytes(n, "big")

def b2i(b):
    return int.from_bytes(b, "big")

def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))

def short(b, n=16):
    h = b.hex()
    return h if len(h) <= 2 * n else h[: 2 * n] + "..."

def raw_enc(pub_nums, m_int):          # C = M^e mod N
    return pow(m_int, pub_nums.e, pub_nums.n)


# ------------------------------------------------------------------- keys
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
PUB = public_key.public_numbers()
PRIV = private_key.private_numbers()
N, E, D = PUB.n, PUB.e, PRIV.d
K = (N.bit_length() + 7) // 8           # modulus length in bytes (256)
print(f"RSA-{N.bit_length()} key generated (k = {K} bytes)")


# ======================================================================
# 1. TEXTBOOK RSA
# ======================================================================
banner("1. TEXTBOOK RSA  (no padding)  - catastrophic")

m = b"attack at dawn"
c1 = raw_enc(PUB, b2i(m))
c2 = raw_enc(PUB, b2i(m))
print(f"Encrypt same message twice -> identical ciphertext? {c1 == c2}")
print("  => deterministic: attacker can build a dictionary of likely plaintexts")

# Malleability: (2^e * C) mod N decrypts to 2*M, no key needed by the attacker
mauled = (pow(2, E, N) * c1) % N
recovered = pow(mauled, D, N)
print(f"Attacker multiplies C by 2^e. Victim decrypts to 2*M? {recovered == 2 * b2i(m)}")
print("  => malleable: ciphertext can be altered in a controlled way")

# Small-message weakness: M^e < N means e-th root over the integers breaks it
tiny = b2i(b"hi")
print(f"Tiny message: M^e < N? {tiny ** E < N}  (e=65537 is safe here, e=3 would not be)")


# ======================================================================
# 2. PKCS#1 v1.5 ENCRYPTION
# ======================================================================
banner("2. PKCS#1 v1.5 ENCRYPTION  - randomized, but legacy")

ct_a = public_key.encrypt(m, padding.PKCS1v15())
ct_b = public_key.encrypt(m, padding.PKCS1v15())
print(f"Same message twice -> identical ciphertext? {ct_a == ct_b}  (random PS bytes)")
print(f"Round trip OK: {private_key.decrypt(ct_a, padding.PKCS1v15()) == m}")

# Peek at the structure:  00 || 02 || PS (>=8 nonzero random bytes) || 00 || M
em = i2b(pow(b2i(ct_a), D, N), K)
print(f"Encoded block starts with 00 02: {em[:2].hex()}   layout: 00 02 | PS | 00 | M")


def pkcs1v15_oracle(ciphertext_int):
    """What a vulnerable server leaks: 'did the padding parse?' (Bleichenbacher 1998)"""
    block = i2b(pow(ciphertext_int, D, N), K)
    return block[0] == 0x00 and block[1] == 0x02

print(f"Oracle says a genuine ciphertext conforms: {pkcs1v15_oracle(b2i(ct_a))}")
print(f"Oracle says a random ciphertext conforms:   {pkcs1v15_oracle(b2i(os.urandom(K - 1)))}"
      "  (true only ~1 in 2^16)")
print("  => attacker mauls C by s^e, asks the yes/no oracle, and each 'yes' narrows M")
print("  => a single padding-error signal can decrypt anything (Bleichenbacher 1998, ROBOT 2017)")


# ======================================================================
# 3. OAEP FROM SCRATCH  -  matches the diagram
# ======================================================================
banner("3. OAEP FROM SCRATCH  (Bellare-Rogaway 1994, as in the diagram)")

K0 = 32           # bits of r  -> 256 bits  ("k0 bits long")
K1 = 32           # bytes of 000..00 -> 256 bits  ("k1 bits long")
NB = K - 1        # n = padded-message length; K-1 keeps the integer < N


def mgf1(seed, length, h=hashlib.sha256):
    out, counter = b"", 0
    while len(out) < length:
        out += h(seed + i2b(counter, 4)).digest()
        counter += 1
    return out[:length]

def G(r):                      # k0 bits  -> (n - k0) bits
    return mgf1(b"G" + r, NB - K0)

def H(x):                      # (n - k0) bits -> k0 bits
    return mgf1(b"H" + x, K0)

MAX_MSG = NB - K0 - K1         # n - k1 - k0


def oaep_pad(message, r=None):
    assert len(message) <= MAX_MSG, f"message must be <= {MAX_MSG} bytes"
    r = r or os.urandom(K0)
    # Message || 000..00, left-padded with zeros to fixed length n-k0 ("pad with zeros")
    block = message.ljust(MAX_MSG, b"\x00") + b"\x00" * K1
    # (A) X = (M || 0^k1)  XOR  G(r)
    X = xor(block, G(r))
    # (B) Y = r XOR H(X)
    Y = xor(r, H(X))
    return X + Y, len(message)


def oaep_unpad(padded, msg_len):
    X, Y = padded[: NB - K0], padded[NB - K0:]
    r = xor(Y, H(X))                       # recover r
    block = xor(X, G(r))                   # recover M || 0^k1
    redundancy = block[MAX_MSG:]
    if redundancy != b"\x00" * K1:         # integrity check: 000..00 must survive
        raise ValueError("OAEP decoding error")
    return block[:msg_len]


msg = b"Hello OAEP, built by hand!"
padded, L = oaep_pad(msg)
print(f"n = {NB} bytes, r = {K0} B, zeros = {K1} B, max message = {MAX_MSG} B")
print(f"X = {short(padded[:NB - K0])}")
print(f"Y = {short(padded[NB - K0:])}")

c = raw_enc(PUB, b2i(padded))
plain = oaep_unpad(i2b(pow(c, D, N), NB), L)
print(f"RSA round trip: {plain == msg}  -> {plain.decode()}")

# Randomized?
p1, _ = oaep_pad(msg); p2, _ = oaep_pad(msg)
print(f"Padding same message twice gives different output: {p1 != p2}")

# Tamper test: flip ONE bit in X -> H(X) changes -> r wrong -> G(r) wrong -> zeros destroyed
bad = bytearray(padded); bad[0] ^= 0x01
try:
    oaep_unpad(bytes(bad), L)
    print("Tamper: NOT detected (bug!)")
except ValueError as e:
    print(f"Flip 1 bit of X -> rejected ({e})   <- 'all-or-nothing' avalanche")

# Fixed r makes the construction deterministic, which shows why r must be random
fixed_r = bytes(K0)
d1, _ = oaep_pad(msg, fixed_r); d2, _ = oaep_pad(msg, fixed_r)
print(f"With a fixed r the output repeats: {d1 == d2}  (r must be fresh randomness)")


# ======================================================================
# 4. OAEP, PKCS#1 v2.2  (production)
# ======================================================================
banner("4. OAEP, PKCS#1 v2.2  (library)  - use this one")

oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ct = public_key.encrypt(msg, oaep)
print(f"Round trip OK: {private_key.decrypt(ct, oaep) == msg}")
print(f"Max message for RSA-2048/SHA-256: {K - 2 * 32 - 2} bytes")

# The standardized variant replaces the 'k1 zero bits' with lHash(label) || PS || 0x01
# and adds a leading 0x00 byte so the integer is always < N.
em = i2b(pow(b2i(ct), D, N), K)
print(f"Leading byte is 00: {em[0] == 0}  | layout: 00 | maskedSeed(32) | maskedDB(223)")

wrong = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"other")
try:
    private_key.decrypt(ct, wrong)
except ValueError:
    print("Wrong label -> decryption fails (labels bind ciphertext to a context)")


# ======================================================================
# 5. SIGNATURES  -  the half the article does not cover
# ======================================================================
banner("5. RSA SIGNATURES: PKCS#1 v1.5 vs PSS  (S = EM^d mod N)")

doc = b"Transfer $100 to Alice"
s15a = private_key.sign(doc, padding.PKCS1v15(), hashes.SHA256())
s15b = private_key.sign(doc, padding.PKCS1v15(), hashes.SHA256())
print(f"v1.5 signatures deterministic (same twice)? {s15a == s15b}")

pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
sp_a = private_key.sign(doc, pss, hashes.SHA256())
sp_b = private_key.sign(doc, pss, hashes.SHA256())
print(f"PSS signatures deterministic (same twice)?  {sp_a == sp_b}  (random salt)")

public_key.verify(sp_a, doc, pss, hashes.SHA256())
print("PSS verifies OK")
try:
    public_key.verify(sp_a, b"Transfer $900 to Mallory", pss, hashes.SHA256())
except Exception:
    print("PSS rejects tampered document")

print("\nDone. See README.md for the diagram and the 'what's missing' table.")
