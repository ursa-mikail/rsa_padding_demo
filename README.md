# RSA Padding Lab

A runnable walkthrough of RSA padding, from broken to best practice, with a from-scratch
implementation of the OAEP construction shown in the diagram.

```bash
pip install cryptography
python demo.py
```

## What the demo shows

| # | Scheme | What you see |
|---|--------|--------------|
| 1 | Textbook RSA (no padding) | Same plaintext gives the same ciphertext; multiplying `C` by `2^e` makes the victim decrypt `2*M` |
| 2 | PKCS#1 v1.5 encryption | Randomized, `00 02 PS 00 M` layout, plus the yes/no "padding oracle" that Bleichenbacher exploits |
| 3 | OAEP from scratch | `G(r)`, `H(X)`, `X‖Y`, then unpadding with the `000..00` integrity check and a bit-flip tamper test |
| 4 | OAEP, PKCS#1 v2.2 (library) | The production variant, with labels and the leading `00` byte |
| 5 | Signatures: v1.5 vs PSS | v1.5 is deterministic, PSS is salted. This is the half the article skips |

## The diagram, as math

Parameters: the padded message is `n` bits. `r` is `k0` random bits. The zero block is `k1` bits.
The message is `n - k0 - k1` bits. `G` expands `k0` to `n-k0` bits. `H` compresses `n-k0` to `k0` bits.

```mermaid
flowchart TB
    subgraph PAD["PADDING"]
        direction TB
        M["Message<br/>n-k0-k1 bits"] --> C1["M ‖ 000..00"]
        Z["000..00<br/>k1 bits"] --> C1
        R["r (random)<br/>k0 bits"] --> G1["G(r)"]
        C1 --> X1(("⊕"))
        G1 --> X1
        X1 --> X["X = (M‖0^k1) ⊕ G(r)"]
        X --> H1["H(X)"]
        H1 --> X2(("⊕"))
        R --> X2
        X2 --> Y["Y = r ⊕ H(X)"]
    end

    X --> OUT["Padded message = X ‖ Y<br/>(this is what RSA encrypts)"]
    Y --> OUT

    subgraph UNPAD["UNPADDING"]
        direction TB
        UX["X"] --> H2["H(X)"]
        UY["Y"] --> X3(("⊕"))
        H2 --> X3
        X3 --> UR["r = Y ⊕ H(X)"]
        UR --> G2["G(r)"]
        UX --> X4(("⊕"))
        G2 --> X4
        X4 --> SPLIT["M ‖ 000..00"]
        SPLIT --> CHK{"last k1 bits all zero?"}
        CHK -- yes --> MSG["Message"]
        CHK -- no --> ERR["reject"]
    end

    OUT --> UX
    OUT --> UY
```

**Why it works.** `r` is fresh randomness, so the same message never encrypts the same way.
`H(X)` hides `r`, and `G(r)` hides the message. Changing any bit of `X` or `Y` scrambles both
`r` and the message, so the trailing `000..00` is destroyed and decoding fails. That zero block
is the redundancy that provides integrity (plaintext awareness).

## Original OAEP vs the standardized one

The diagram is the **original 1994 Bellare-Rogaway** form. The standard you get from
`padding.OAEP` is **PKCS#1 v2.2 / RFC 8017**, which is the same two-round Feistel-like idea
with different bookkeeping:

| | Original (diagram, `demo.py` section 3) | PKCS#1 v2.2 (section 4) |
|---|---|---|
| Redundancy | `k1` zero bits | `lHash(label)` followed by padding `PS` and a `0x01` marker |
| Random seed | `r`, `k0` bits | `seed`, one hash length |
| `G` / `H` | Generic random oracles | Both are MGF1 over the chosen hash |
| Leading byte | none | `0x00`, so the value is always below `N` |
| Label | none | optional, binds a ciphertext to a context |
| Layout | `X ‖ Y` | `00 ‖ maskedSeed ‖ maskedDB` |

## Which padding is still missing?

The article is about **encryption** padding. In decreasing order of importance, here is what is
not covered:

1. **RSA-PSS (signature padding).** This is the biggest gap. Encryption (`C = M^e`) and
   signing (`S = EM^d`) are different operations with different padding. PSS is the modern
   standard for signatures (RFC 8017), is required by TLS 1.3 for RSA signatures, and has a
   security proof. Its structure is the same masking idea as OAEP, with a hash of the message
   and a random salt. Demonstrated in `demo.py` section 5.
2. **PKCS#1 v1.5 signatures (EMSA-PKCS1-v1_5).** Deterministic and still extremely common in
   certificates and legacy systems. It has no security proof, and implementations with lax
   parsing have been forged (Bleichenbacher's e=3 attack, 2006). Not covered by the article.
3. **Textbook RSA, explained as the baseline.** The article says to pad but does not show why
   unpadded RSA fails: it is deterministic and malleable. Demonstrated in section 1.
4. **Hybrid encryption (RSA-KEM / RSA-OAEP wrapping a symmetric key).** Not a padding as such, but it is how
   padding is used in practice: RSA only wraps a random AES key, since OAEP caps messages at
   `k - 2*hLen - 2` bytes (190 bytes for RSA-2048 with SHA-256).
5. **Legacy and niche schemes:** ISO 9796-2 (signatures with message recovery) and ANSI X9.31
   (a *signature* padding for financial use, now superseded by PSS in FIPS 186-4). These are mostly of
   historical interest.

### Corrections to common claims

- **ANSI X9.31 is a signature padding scheme, not an encryption one.** It is not "the old
  banking encryption padding", and it is not the origin of Bleichenbacher-style attacks. Those
  target PKCS#1 v1.5 *encryption*.
- **"PKCS#1 v1.5 is insecure" is true for encryption, not uniformly for signatures.** v1.5
  encryption is broken by padding oracles. v1.5 signatures are still widely used and
  secure when parsed strictly, though PSS is preferred for new designs.
- **OAEP is not oracle-proof by itself.** Manger's 2001 attack breaks implementations that leak
  *which* check failed (leading byte vs hash mismatch). Use a vetted library, return one
  generic error, and keep timing constant.

## Recommendations

| Use case | Use |
|---|---|
| Encrypting data with RSA | RSA-OAEP (SHA-256 or better), or better still, hybrid encryption |
| Signing with RSA | RSA-PSS |
| New designs generally | Consider X25519 and Ed25519 or ECDSA instead of RSA |
| Never | Textbook RSA, hand-rolled padding in production |

> `demo.py` section 3 is educational. It is not constant-time and its zero check is not hardened.
> Do not use it to protect real data.

## Files

- `demo.py`: the full demo
- `README.md`: this file
