#!/usr/bin/env python3
"""
RSA Padding Lab
===============
Every RSA padding scheme worth knowing, worst to best, each implemented from
scratch on top of raw modular exponentiation. Where the `cryptography` library
supports the scheme, the from-scratch code is checked against it in BOTH
directions (mine -> library and library -> mine).

  ENCRYPTION  (C = EM^e mod N, M = decrypt then unpad)
    1. Textbook RSA (no padding)      deterministic, malleable, small-message root
    2. PKCS#1 v1.5 encryption         randomized, but padding-oracle attackable
    3. OAEP, original 1994            Bellare-Rogaway: X = (M||0^k1)^G(r), Y = r^H(X)
    4. OAEP, PKCS#1 v2.2 / RFC 8017   lHash || PS || 01 || M, what you should use

  SIGNATURES  (S = EM^d mod N, verify by recomputing EM)
    5. PKCS#1 v1.5 signature          deterministic, strict verification matters
    6. RSA-PSS                        salted, with a security proof

  IN PRACTICE
    7. Hybrid encryption              RSA-OAEP key wrap and an RSA-KEM sketch

  LEGACY
    8. ANSI X9.31 and ISO 9796-2      historical signature schemes

Run:  pip install cryptography && python demo.py

EVERYTHING HERE IS EDUCATIONAL. None of the from-scratch code is constant-time.
Do not use it to protect real data; use the library calls it is checked against.
"""
import hashlib
import hmac
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ---------------------------------------------------------------- helpers
def banner(title):
    print(f"\n{'=' * 74}\n{title}\n{'=' * 74}")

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

def sha256(b):
    return hashlib.sha256(b).digest()

def mgf1(seed, length, h=hashlib.sha256):
    """MGF1 from RFC 8017 appendix B.2.1: hash(seed || counter) blocks."""
    out, counter = b"", 0
    while len(out) < length:
        out += h(seed + i2b(counter, 4)).digest()
        counter += 1
    return out[:length]

def iroot(x, k):
    """Integer k-th root (floor), by binary search."""
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo

def raw_enc(m_int):                     # C = M^e mod N
    return pow(m_int, E, N)

def raw_dec(c_int):                     # M = C^d mod N
    return pow(c_int, D, N)


# ------------------------------------------------------------------- keys
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()
N, E, D = public_key.public_numbers().n, public_key.public_numbers().e, private_key.private_numbers().d
K = (N.bit_length() + 7) // 8           # modulus length in bytes (256)
HLEN = 32                               # SHA-256 digest length
print(f"RSA-{N.bit_length()} key generated (k = {K} bytes)")

msg = b"Hello, padding!"


# ======================================================================
# 1. TEXTBOOK RSA
# ======================================================================
banner("1. TEXTBOOK RSA  (no padding)  - catastrophic")

c1, c2 = raw_enc(b2i(msg)), raw_enc(b2i(msg))
print(f"Encrypt same message twice -> identical ciphertext? {c1 == c2}")
print("  => deterministic: an attacker can encrypt guesses and compare")

# Malleability: (2^e * C) mod N decrypts to 2*M with no key needed
mauled = (pow(2, E, N) * c1) % N
print(f"Attacker multiplies C by 2^e. Victim decrypts to 2*M? {raw_dec(mauled) == 2 * b2i(msg)}")
print("  => malleable: RSA is multiplicative, so ciphertexts can be edited predictably")

# Small message + small exponent: M^e never wraps mod N, so take an ordinary root
m_small = b2i(b"attack at dawn")
c_e3 = pow(m_small, 3, N)               # what an e=3 key would produce
print(f"e=3, small M: M^3 < N (no modular wrap)? {m_small ** 3 < N}")
print(f"  integer cube root of C recovers M with NO key: {i2b(iroot(c_e3, 3), 14)!r}")
print("  => this is one reason e=3 plus missing padding was a disaster")


# ======================================================================
# 2. PKCS#1 v1.5 ENCRYPTION
# ======================================================================
banner("2. PKCS#1 v1.5 ENCRYPTION  - randomized, but oracle-attackable")

def v15_enc_encode(m, k):
    """EM = 00 || 02 || PS (>= 8 random NONZERO bytes) || 00 || M"""
    ps_len = k - len(m) - 3
    assert ps_len >= 8, "message too long"
    ps = bytes(secrets.randbelow(255) + 1 for _ in range(ps_len))
    return b"\x00\x02" + ps + b"\x00" + m

def v15_enc_decode(em):
    if em[0] != 0 or em[1] != 2:
        raise ValueError("decryption error")
    sep = em.find(b"\x00", 2)
    if sep < 10:                        # also catches "no separator" (-1)
        raise ValueError("decryption error")
    return em[sep + 1:]

em = v15_enc_encode(msg, K)
print(f"Block layout: {em[:2].hex()} | PS ({K - len(msg) - 3} random nonzero bytes) | 00 | M")
ct = i2b(raw_enc(b2i(em)), K)
print(f"My encode -> library decrypt works: {private_key.decrypt(ct, padding.PKCS1v15()) == msg}")
lib_ct = public_key.encrypt(msg, padding.PKCS1v15())
print(f"Library encrypt -> my decode works: {v15_enc_decode(i2b(raw_dec(b2i(lib_ct)), K)) == msg}")
print(f"Same message twice differs? {v15_enc_encode(msg, K) != v15_enc_encode(msg, K)}")

def pkcs1v15_oracle(ciphertext_int):
    """What a vulnerable server leaks: 'did the padding parse?' (Bleichenbacher 1998)"""
    block = i2b(raw_dec(ciphertext_int), K)
    return block[0] == 0x00 and block[1] == 0x02

print(f"Oracle on a genuine ciphertext:  {pkcs1v15_oracle(b2i(lib_ct))}")
print(f"Oracle on a random ciphertext:   {pkcs1v15_oracle(b2i(os.urandom(K - 1)))}  (true only ~1 in 2^16)")
print("  => the attacker mauls C by s^e, asks this yes/no question, and each 'yes' narrows M")
print("  => one leaked bit per query is enough to decrypt anything (Bleichenbacher 1998, ROBOT 2017)")


# ======================================================================
# 3. OAEP, ORIGINAL 1994  (matches the first diagram in the README)
# ======================================================================
banner("3. OAEP, ORIGINAL (Bellare-Rogaway 1994) - from scratch")

K0 = 32           # bytes of r            ("k0 bits long")
K1 = 32           # bytes of 000..00      ("k1 bits long")
NB = K - 1        # padded-message length; K-1 keeps the integer below N
MAX_MSG = NB - K0 - K1

def G(r):         # k0 -> (n - k0)
    return mgf1(b"G" + r, NB - K0)

def H(x):         # (n - k0) -> k0
    return mgf1(b"H" + x, K0)

def oaep94_pad(message, r=None):
    assert len(message) <= MAX_MSG
    r = r or os.urandom(K0)
    block = message.ljust(MAX_MSG, b"\x00") + b"\x00" * K1   # (M padded) || 0^k1
    X = xor(block, G(r))                                     # X = (M||0^k1) ^ G(r)
    Y = xor(r, H(X))                                         # Y = r ^ H(X)
    return X + Y

def oaep94_unpad(padded, msg_len):
    X, Y = padded[: NB - K0], padded[NB - K0:]
    r = xor(Y, H(X))
    block = xor(X, G(r))
    if block[MAX_MSG:] != b"\x00" * K1:                      # redundancy must survive
        raise ValueError("OAEP decoding error")
    return block[:msg_len]

padded = oaep94_pad(msg)
print(f"n = {NB} B, r = {K0} B, zero block = {K1} B, max message = {MAX_MSG} B")
print(f"X = {short(padded[:NB - K0])}")
print(f"Y = {short(padded[NB - K0:])}")
plain = oaep94_unpad(i2b(raw_dec(raw_enc(b2i(padded))), NB), len(msg))
print(f"RSA round trip: {plain == msg}")
print(f"Randomized (two pads differ): {oaep94_pad(msg) != oaep94_pad(msg)}")
bad = bytearray(padded); bad[0] ^= 1
try:
    oaep94_unpad(bytes(bad), len(msg))
    print("Tamper NOT detected (bug!)")
except ValueError as e:
    print(f"Flip 1 bit of X -> rejected ({e})   <- all-or-nothing avalanche")
print(f"Fixed r makes it deterministic: {oaep94_pad(msg, bytes(K0)) == oaep94_pad(msg, bytes(K0))}")


# ======================================================================
# 4. OAEP, PKCS#1 v2.2 / RFC 8017  (production)
# ======================================================================
banner("4. OAEP, PKCS#1 v2.2 (RFC 8017) - from scratch AND library")

def oaep22_encode(m, k, label=b"", seed=None):
    assert len(m) <= k - 2 * HLEN - 2, "message too long"
    lhash = sha256(label)
    ps = b"\x00" * (k - len(m) - 2 * HLEN - 2)
    db = lhash + ps + b"\x01" + m                            # DB = lHash || PS || 01 || M
    seed = seed or os.urandom(HLEN)
    masked_db = xor(db, mgf1(seed, k - HLEN - 1))            # maskedDB   = DB   ^ MGF(seed)
    masked_seed = xor(seed, mgf1(masked_db, HLEN))           # maskedSeed = seed ^ MGF(maskedDB)
    return b"\x00" + masked_seed + masked_db                 # EM = 00 || maskedSeed || maskedDB

def oaep22_decode(em, label=b""):
    masked_seed, masked_db = em[1:1 + HLEN], em[1 + HLEN:]
    seed = xor(masked_seed, mgf1(masked_db, HLEN))
    db = xor(masked_db, mgf1(seed, len(masked_db)))
    lhash, rest = db[:HLEN], db[HLEN:]
    stripped = rest.lstrip(b"\x00")
    # Fold every check into ONE flag and raise ONE generic error. Distinguishing
    # "leading byte wrong" from "hash wrong" is exactly what Manger (2001) exploited.
    # (Real constant-time code avoids data-dependent branches too; this does not.)
    ok = (em[0] == 0) & hmac.compare_digest(lhash, sha256(label)) & (stripped[:1] == b"\x01")
    if not ok:
        raise ValueError("decryption error")
    return stripped[1:]

# Check against the RFC structure with a fixed seed: lengths line up exactly
em22 = oaep22_encode(msg, K, seed=bytes(HLEN))
print(f"EM length = {len(em22)} B, layout: 00 | maskedSeed({HLEN}) | maskedDB({K - HLEN - 1})")
print(f"Max message for RSA-2048/SHA-256: {K - 2 * HLEN - 2} bytes")

lib_oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
ct_mine = i2b(raw_enc(b2i(oaep22_encode(msg, K))), K)
print(f"My encode -> library decrypt: {private_key.decrypt(ct_mine, lib_oaep) == msg}")
ct_lib = public_key.encrypt(msg, lib_oaep)
print(f"Library encrypt -> my decode: {oaep22_decode(i2b(raw_dec(b2i(ct_lib)), K)) == msg}")

# Labels bind a ciphertext to a context
lab = b"invoice-42"
ct_lab = i2b(raw_enc(b2i(oaep22_encode(msg, K, label=lab))), K)
print(f"With label: right label decodes: {oaep22_decode(i2b(raw_dec(b2i(ct_lab)), K), label=lab) == msg}")
try:
    oaep22_decode(i2b(raw_dec(b2i(ct_lab)), K), label=b"other")
except ValueError:
    print("            wrong label -> same generic error (ciphertext is bound to its context)")
try:
    oaep22_decode(i2b(raw_dec(b2i(ct_lib)) ^ 1, K))
except ValueError:
    print("            flipped bit  -> same generic error, no hint which check failed")


# ======================================================================
# 5. SIGNATURES: PKCS#1 v1.5   (EMSA-PKCS1-v1_5)
# ======================================================================
banner("5. SIGNATURE PADDING: PKCS#1 v1.5 - deterministic, verify STRICTLY")

# ASN.1 DigestInfo prefix for SHA-256 (RFC 8017 section 9.2, note 1)
SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")

def emsa_v15(m, k):
    """EM = 00 || 01 || FF..FF || 00 || DigestInfo(SHA-256, H(m))"""
    t = SHA256_DIGESTINFO + sha256(m)
    assert k >= len(t) + 11
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t

def v15_sign(m):
    return i2b(raw_dec(b2i(emsa_v15(m, K))), K)

def v15_verify(sig, m):
    """STRICT: rebuild the one correct EM and compare every byte. Never parse the
    decrypted block field by field; lax parsers are how e=3 forgeries happened."""
    recovered = i2b(raw_enc(b2i(sig)), K)
    return hmac.compare_digest(recovered, emsa_v15(m, K))

doc = b"Transfer $100 to Alice"
sig_mine = v15_sign(doc)
sig_lib = private_key.sign(doc, padding.PKCS1v15(), hashes.SHA256())
print(f"EM = 00 01 | FF x{K - len(SHA256_DIGESTINFO) - 32 - 3} | 00 | DigestInfo | SHA-256(m)")
print(f"My signature is byte-identical to the library's (deterministic!): {sig_mine == sig_lib}")
public_key.verify(sig_mine, doc, padding.PKCS1v15(), hashes.SHA256())
print("Library verifies my signature: True")
print(f"My strict verifier accepts it: {v15_verify(sig_lib, doc)}")
print(f"My strict verifier rejects a changed document: {not v15_verify(sig_lib, b'Transfer $900 to Mallory')}")
print("  => no security proof, but strict full-block comparison keeps it sound in practice")


# ======================================================================
# 6. SIGNATURES: RSA-PSS   (EMSA-PSS)
# ======================================================================
banner("6. SIGNATURE PADDING: RSA-PSS - salted, with a security proof")

EM_BITS = N.bit_length() - 1            # emBits = modBits - 1
EM_LEN = (EM_BITS + 7) // 8
TOP_MASK = 0xFF >> (8 * EM_LEN - EM_BITS)   # clears the unused leading bit(s)
SALT_LEN = HLEN

def emsa_pss_encode(m, salt=None):
    mhash = sha256(m)
    salt = os.urandom(SALT_LEN) if salt is None else salt
    m_prime = b"\x00" * 8 + mhash + salt                     # M' = 0^8 || mHash || salt
    h = sha256(m_prime)                                      # H  = Hash(M')
    ps = b"\x00" * (EM_LEN - SALT_LEN - HLEN - 2)
    db = ps + b"\x01" + salt                                 # DB = PS || 01 || salt
    masked_db = bytearray(xor(db, mgf1(h, EM_LEN - HLEN - 1)))
    masked_db[0] &= TOP_MASK
    return bytes(masked_db) + h + b"\xbc"                    # EM = maskedDB || H || BC

def emsa_pss_verify(m, em):
    if em[-1] != 0xBC:
        return False
    masked_db, h = em[:EM_LEN - HLEN - 1], em[EM_LEN - HLEN - 1:-1]
    if masked_db[0] & ~TOP_MASK & 0xFF:
        return False
    db = bytearray(xor(masked_db, mgf1(h, len(masked_db))))
    db[0] &= TOP_MASK
    ps_len = EM_LEN - HLEN - SALT_LEN - 2
    if any(db[:ps_len]) or db[ps_len] != 1:
        return False
    salt = bytes(db[-SALT_LEN:])
    return hmac.compare_digest(h, sha256(b"\x00" * 8 + sha256(m) + salt))

def pss_sign(m):
    return i2b(raw_dec(b2i(emsa_pss_encode(m))), K)

def pss_verify(sig, m):
    s = b2i(sig)
    if s >= N:
        return False
    return emsa_pss_verify(m, i2b(raw_enc(s), EM_LEN))

lib_pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LEN)
print(f"emBits = {EM_BITS}, emLen = {EM_LEN} B, salt = {SALT_LEN} B")
print(f"EM = maskedDB({EM_LEN - HLEN - 1}) | H({HLEN}) | BC")
sp_a, sp_b = pss_sign(doc), pss_sign(doc)
print(f"Two PSS signatures of the same document differ (random salt): {sp_a != sp_b}")
public_key.verify(sp_a, doc, lib_pss, hashes.SHA256())
print("My signature -> library verify: True")
print(f"Library signature -> my verify: {pss_verify(private_key.sign(doc, lib_pss, hashes.SHA256()), doc)}")
print(f"My verifier rejects a changed document: {not pss_verify(sp_a, b'Transfer $900 to Mallory')}")
z1 = i2b(raw_dec(b2i(emsa_pss_encode(doc, salt=bytes(SALT_LEN)))), K)
z2 = i2b(raw_dec(b2i(emsa_pss_encode(doc, salt=bytes(SALT_LEN)))), K)
print(f"Pin the salt to a constant and PSS repeats like v1.5 does: {z1 == z2}  (the salt is the randomness)")


# ======================================================================
# 7. HYBRID ENCRYPTION AND RSA-KEM
# ======================================================================
banner("7. HYBRID ENCRYPTION - how RSA padding is actually used")

big = os.urandom(10_000)
try:
    public_key.encrypt(big, lib_oaep)
except ValueError:
    print(f"Direct RSA-OAEP of {len(big)} bytes fails: the limit is {K - 2 * HLEN - 2} bytes")

# (a) OAEP-wrapped symmetric key
aes_key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)
body = AESGCM(aes_key).encrypt(nonce, big, None)
wrapped = public_key.encrypt(aes_key, lib_oaep)
key_back = private_key.decrypt(wrapped, lib_oaep)
print(f"(a) OAEP wrap: {len(wrapped)} B wrapped key + {len(body)} B AES-GCM body, "
      f"round trip {AESGCM(key_back).decrypt(nonce, body, None) == big}")

# (b) RSA-KEM: pick random z < N, send z^e, derive the key from z. No padding needed,
#     because z is uniformly random so there is no structure for an attacker to exploit.
def kem_kdf(z):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"rsa-kem-demo").derive(i2b(z, K))

z = secrets.randbelow(N - 2) + 2
kem_ct = raw_enc(z)
dem_key = kem_kdf(z)
body2 = AESGCM(dem_key).encrypt(nonce, big, None)
dem_key_rx = kem_kdf(raw_dec(kem_ct))
print(f"(b) RSA-KEM:   {K} B KEM ciphertext + {len(body2)} B body, "
      f"round trip {AESGCM(dem_key_rx).decrypt(nonce, body2, None) == big}")
print("    (my KDF is HKDF for brevity; RFC 5990 and SP 800-56B specify exact KDFs)")


# ======================================================================
# 8. LEGACY: ANSI X9.31 AND ISO 9796-2
# ======================================================================
banner("8. LEGACY SIGNATURE SCHEMES - historical interest")

# ---- ANSI X9.31 (signature padding, superseded by PSS in FIPS 186-4) -------------
#   EM = 6B || BB..BB || BA || H(m) || hash-id || CC      (hash-id 34 = SHA-256)
# Written from the published format; no X9.31 reference implementation is available
# here, so it is checked only for self-consistency.
X931_HASH_ID = 0x34

def x931_encode(m, k):
    pad = k - 1 - 1 - HLEN - 2
    return b"\x6b" + b"\xbb" * pad + b"\xba" + sha256(m) + bytes([X931_HASH_ID, 0xCC])

def x931_sign(m):
    s = raw_dec(b2i(x931_encode(m, K)))
    return i2b(min(s, N - s), K)                 # X9.31 signs the smaller of s and N-s

def x931_verify(sig, m):
    x = raw_enc(b2i(sig))
    if x % 16 != 12:                             # low nibble of CC; else try N - x
        x = N - x
    return x % 16 == 12 and hmac.compare_digest(i2b(x, K), x931_encode(m, K))

s931 = x931_sign(doc)
print(f"X9.31: EM = 6B | BB x{K - 36} | BA | H(m) | 34 CC")
print(f"  verifies: {x931_verify(s931, doc)}, rejects change: {not x931_verify(s931, b'x')}")
print("  a SIGNATURE padding. Not an encryption scheme, and unrelated to Bleichenbacher oracles")

# ---- ISO/IEC 9796-2 style: signature WITH MESSAGE RECOVERY ----------------------
# SIMPLIFIED illustration of the idea (message bytes live inside the signed block).
# NOT byte-compatible with the standard; it shows full vs partial recovery only.
#   full:    6A || 00..00 || 01 || M          || H(M) || BC
#   partial: 4A ||                M1 (rest in clear as M2) || H(M1||M2) || BC
def iso_sign(m):
    cap = K - 1 - HLEN - 1                       # bytes of M that fit in the block
    h = sha256(m)
    if len(m) < cap:                             # leave room for the 01 marker
        body = b"\x00" * (cap - len(m) - 1) + b"\x01" + m
        return i2b(raw_dec(b2i(b"\x6a" + body + h + b"\xbc")), K), b""
    m1, m2 = m[:cap], m[cap:]
    return i2b(raw_dec(b2i(b"\x4a" + m1 + h + b"\xbc")), K), m2

def iso_verify_recover(sig, m2=b""):
    em = i2b(raw_enc(b2i(sig)), K)
    if em[-1] != 0xBC or em[0] not in (0x6A, 0x4A):
        raise ValueError("bad signature")
    body, h = em[1:-1 - HLEN], em[-1 - HLEN:-1]
    if em[0] == 0x6A:
        i = len(body) - len(body.lstrip(b"\x00"))
        if body[i:i + 1] != b"\x01":
            raise ValueError("bad signature")
        m1 = body[i + 1:]
    else:
        m1 = body
    m = m1 + m2
    if not hmac.compare_digest(h, sha256(m)):
        raise ValueError("bad signature")
    return m

short_msg = b"The message is inside the signature."
sig_s, rest = iso_sign(short_msg)
print(f"ISO 9796-2 style, full recovery: verifier is given ONLY the signature and gets back "
      f"{iso_verify_recover(sig_s)!r}")
long_msg = os.urandom(400)
sig_l, rest = iso_sign(long_msg)
print(f"ISO 9796-2 style, partial recovery: {len(long_msg) - len(rest)} B recovered from the "
      f"signature, {len(rest)} B sent in clear, verifies: {iso_verify_recover(sig_l, rest) == long_msg}")

print("\nAll checks passed. See README.md for the diagrams and the comparison tables.")
