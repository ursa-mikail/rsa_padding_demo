# RSA Padding Lab

A runnable walkthrough of **every RSA padding scheme that matters**, from broken to best practice.
Each one is implemented from scratch on top of raw modular exponentiation, and where the
`cryptography` library supports the scheme the from-scratch code is checked against it in both
directions (my output decrypts or verifies in the library, and the library's output decodes in mine).

```bash
pip install cryptography
python demo.py
```

> **Everything in `demo.py` is educational.** None of the from-scratch code is constant-time.
> Do not use it to protect real data. Use the library calls it is checked against.

## Map of the schemes

```mermaid
flowchart LR
    RSA["RSA padding"] --> ENC["Encryption<br/>C = EM^e mod N"]
    RSA --> SIG["Signatures<br/>S = EM^d mod N"]
    RSA --> PRAC["In practice"]

    ENC --> E1["1. Textbook<br/>BROKEN"]
    ENC --> E2["2. PKCS#1 v1.5<br/>legacy, oracle-attackable"]
    ENC --> E3["3. OAEP 1994<br/>the original idea"]
    ENC --> E4["4. OAEP RFC 8017<br/>USE THIS"]

    SIG --> S1["5. PKCS#1 v1.5<br/>OK if verified strictly"]
    SIG --> S2["6. RSA-PSS<br/>USE THIS"]
    SIG --> S3["8. X9.31, ISO 9796-2<br/>legacy"]

    PRAC --> P1["7. Hybrid<br/>RSA wraps an AES key"]

    style E1 fill:#f8d7da,stroke:#c0392b
    style E2 fill:#fff3cd,stroke:#b9770e
    style E4 fill:#d4edda,stroke:#1e8449
    style S2 fill:#d4edda,stroke:#1e8449
    style S1 fill:#fff3cd,stroke:#b9770e
```

## What the demo shows

| # | Scheme | Kind | What you see | Checked against library |
|---|--------|------|--------------|:---:|
| 1 | Textbook RSA | encryption | Same plaintext gives the same ciphertext. Multiplying `C` by `2^e` makes the victim decrypt `2*M`. With `e=3` a short message falls to an integer cube root. | n/a |
| 2 | PKCS#1 v1.5 | encryption | `00 02 PS 00 M` layout, randomized, plus the yes/no padding oracle Bleichenbacher exploits | yes |
| 3 | OAEP, original 1994 | encryption | `G(r)`, `H(X)`, `X‖Y`, the `000..00` integrity check and a bit-flip tamper test | n/a (not standardized) |
| 4 | OAEP, RFC 8017 | encryption | `lHash ‖ PS ‖ 01 ‖ M`, labels, one generic error for every failure | yes |
| 5 | PKCS#1 v1.5 | signature | Deterministic, **byte-identical** to the library's signature, strict full-block verification | yes |
| 6 | RSA-PSS | signature | Random salt, `maskedDB ‖ H ‖ BC`, signatures differ every time | yes |
| 7 | Hybrid, RSA-KEM | in practice | A 10 KB message that OAEP cannot encrypt directly, handled via an AES-GCM key | yes (OAEP wrap) |
| 8 | ANSI X9.31, ISO 9796-2 | signature | Legacy layouts, message recovery from the signature itself | no (see notes) |

---

## 1. Textbook RSA

No padding at all: `C = M^e mod N`. Three separate failures, all shown in the demo.

```mermaid
flowchart TB
    T["C = M^e mod N<br/>no randomness, no structure"] --> A["Deterministic"]
    T --> B["Malleable"]
    T --> C["Short M and small e"]

    A --> A1["Same M gives same C"]
    A1 --> A2["Attacker encrypts guesses<br/>and compares ciphertexts"]

    B --> B1["C' = C · 2^e mod N"]
    B1 --> B2["Victim decrypts C' to 2·M<br/>attacker never touched the key"]

    C --> C1["M^e < N, so no modular wrap"]
    C1 --> C2["Ordinary integer e-th root of C<br/>recovers M"]
```

Randomization and structure are exactly what every later scheme adds.

## 2. PKCS#1 v1.5 encryption

```mermaid
flowchart LR
    subgraph EM["Encoded block EM, k bytes"]
        direction LR
        A["00"] ~~~ B["02"] ~~~ C["PS<br/>at least 8 random<br/>NONZERO bytes"] ~~~ D["00"] ~~~ E["M"]
    end
```

Randomized, so ciphertexts differ. But the *decoder* has a structural check ("does it start
`00 02`?") and if a server reveals the answer, even by an error message or a timing difference,
that single bit is an oracle:

```mermaid
sequenceDiagram
    participant A as Attacker
    participant S as Server with RSA key
    Note over A: Has a target ciphertext C
    loop until M is pinned down
        A->>A: C' = C · s^e mod N (pick s)
        A->>S: send C'
        S->>S: decrypt, check "starts with 00 02?"
        S-->>A: padding OK or padding error
        Note over A: an OK means s·M mod N lies in a known range,<br/>which narrows the interval containing M
    end
    Note over A: M recovered without the private key
```

About 1 in 2^16 random values conforms, so the attacker gets a useful "yes" often enough to
converge (Bleichenbacher 1998, still found in the wild as ROBOT, 2017). The demo implements the
oracle function but, deliberately, not the full attack.

## 3. OAEP, original 1994 (Bellare-Rogaway)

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

## 4. OAEP, PKCS#1 v2.2 / RFC 8017 (the one to use)

Same two-round masking idea, with different bookkeeping. Both `G` and `H` are MGF1.

```mermaid
flowchart TB
    subgraph ENC["ENCODING"]
        direction TB
        LAB["label<br/>(usually empty)"] --> LH["lHash = Hash(label)"]
        LH --> DB["DB = lHash ‖ PS ‖ 01 ‖ M"]
        PS["PS = zero bytes<br/>(fills the block)"] --> DB
        MSG["M"] --> DB
        SEED["seed<br/>hLen random bytes"] --> MG1["MGF1(seed)"]
        DB --> XA(("⊕"))
        MG1 --> XA
        XA --> MDB["maskedDB"]
        MDB --> MG2["MGF1(maskedDB)"]
        SEED --> XB(("⊕"))
        MG2 --> XB
        XB --> MS["maskedSeed"]
    end

    MS --> EM["EM = 00 ‖ maskedSeed ‖ maskedDB"]
    MDB --> EM
    EM --> RSA["RSA: C = EM^e mod N"]

    subgraph DEC["DECODING"]
        direction TB
        D1["Split EM into<br/>00, maskedSeed, maskedDB"] --> D2["seed = maskedSeed ⊕ MGF1(maskedDB)"]
        D2 --> D3["DB = maskedDB ⊕ MGF1(seed)"]
        D3 --> D4{"leading 00?<br/>lHash matches?<br/>zeros then 01?"}
        D4 -- "all yes" --> D5["M"]
        D4 -- "any no" --> D6["ONE generic error"]
    end

    RSA --> D1
```

### Original vs standardized

| | Original (section 3) | PKCS#1 v2.2 (section 4) |
|---|---|---|
| Redundancy | `k1` zero bits | `lHash(label)`, then padding `PS`, then a `0x01` marker |
| Random seed | `r`, `k0` bits | `seed`, one hash length |
| `G` / `H` | Generic random oracles | Both are MGF1 over the chosen hash |
| Leading byte | none | `0x00`, so the value is always below `N` |
| Label | none | optional, binds a ciphertext to a context |
| Layout | `X ‖ Y` | `00 ‖ maskedSeed ‖ maskedDB` |
| Message limit | `n - k0 - k1` | `k - 2·hLen - 2` (190 bytes for RSA-2048 with SHA-256) |

**OAEP is not oracle-proof by itself.** Manger's 2001 attack breaks implementations that leak
*which* check failed (leading byte versus hash mismatch). `demo.py` folds every check into one
flag and raises one generic error to show the shape of the fix, but real constant-time code also
avoids data-dependent branches, which the demo does not. Use a vetted library.

## 5. PKCS#1 v1.5 signatures (EMSA-PKCS1-v1_5)

```mermaid
flowchart LR
    subgraph EM["Encoded message EM, k bytes"]
        direction LR
        A["00"] ~~~ B["01"] ~~~ C["FF FF ... FF<br/>fills the block"] ~~~ D["00"] ~~~ E["DigestInfo<br/>ASN.1 hash identifier"] ~~~ F["Hash(M)"]
    end
    EM --> S["S = EM^d mod N"]
```

Deterministic: the same message and key always give the same signature. The demo shows its
output is byte-identical to the library's.

```mermaid
flowchart TB
    V1["Received S and message M"] --> V2["EM' = S^e mod N"]
    V2 --> V3["Rebuild the ONE correct EM from M"]
    V3 --> V4{"EM' equals EM,<br/>every byte?"}
    V4 -- yes --> OK["accept"]
    V4 -- no --> BAD["reject"]
    V2 -.-> LAX["LAX parser: read fields out of EM'<br/>and ignore trailing bytes"]
    LAX -.-> FORGE["Forgeries become possible<br/>(Bleichenbacher e=3, 2006)"]
```

The scheme has no security proof, but it is sound in practice **if** the verifier rebuilds the
expected block and compares everything. The failures in the wild came from verifiers that parsed
the block field by field.

## 6. RSA-PSS (EMSA-PSS)

The modern signature padding, with a security proof. Same masking idea as OAEP, applied to a
hash of the message plus a random salt.

```mermaid
flowchart TB
    subgraph SIGN["SIGNING"]
        direction TB
        M["Message M"] --> MH["mHash = Hash(M)"]
        MH --> MP["M' = 00 x8 ‖ mHash ‖ salt"]
        SALT["salt<br/>random"] --> MP
        MP --> HH["H = Hash(M')"]
        SALT --> DB["DB = PS ‖ 01 ‖ salt"]
        HH --> MG["MGF1(H)"]
        DB --> X(("⊕"))
        MG --> X
        X --> MDB["maskedDB<br/>leftmost unused bit cleared"]
        MDB --> EM["EM = maskedDB ‖ H ‖ BC"]
        HH --> EM
        EM --> S["S = EM^d mod N"]
    end

    subgraph VER["VERIFYING"]
        direction TB
        V1["EM = S^e mod N"] --> V2{"ends in BC?"}
        V2 --> V3["Split into maskedDB and H"]
        V3 --> V4["DB = maskedDB ⊕ MGF1(H)"]
        V4 --> V5["Check PS is zeros, then 01<br/>read salt from the end of DB"]
        V5 --> V6["Recompute Hash(00 x8 ‖ Hash(M) ‖ salt)"]
        V6 --> V7{"equals H?"}
        V7 -- yes --> OK["accept"]
        V7 -- no --> BAD["reject"]
    end

    S --> V1
```

Because of the salt, two signatures of the same message differ. The demo also shows that pinning
the salt to a constant makes PSS repeat, so the salt really is the randomness. PSS is required
for RSA signatures in TLS 1.3 handshakes.

## 7. Hybrid encryption

Not a padding, but it is how OAEP is used in practice. OAEP caps the message at 190 bytes for
RSA-2048 with SHA-256, so RSA only protects a short random symmetric key and a symmetric cipher
handles the data.

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Receiver with RSA key
    S->>S: pick random 256-bit key K
    S->>S: body = AES-GCM(K, plaintext)
    S->>S: wrapped = RSA-OAEP(pub, K)
    S->>R: wrapped and body
    R->>R: K = RSA-OAEP-decrypt(priv, wrapped)
    R->>R: plaintext = AES-GCM-decrypt(K, body)
```

**RSA-KEM** goes one step further and needs no padding at all. The sender picks a uniformly
random `z` below `N`, sends `z^e mod N`, and both sides derive the symmetric key from `z`
with a KDF. With nothing structured to attack, there is nothing for padding to protect.

```mermaid
flowchart LR
    Z["z, random below N"] --> CE["KEM ciphertext = z^e mod N"]
    Z --> KDF["KDF(z)"]
    KDF --> K["Symmetric key"]
    K --> AES["AES-GCM encrypts the data"]
    CE --> RX["Receiver: z = CE^d mod N,<br/>then the same KDF(z)"]
```

The demo uses HKDF for brevity. RFC 5990 and NIST SP 800-56B specify exact KDFs for real RSA-KEM.

## 8. Legacy signature schemes

### ANSI X9.31

A **signature** padding for financial use, superseded by PSS in FIPS 186-4. It is not an
encryption scheme.

```mermaid
flowchart LR
    subgraph EM["Encoded message EM"]
        direction LR
        A["6B<br/>header"] ~~~ B["BB BB ... BB<br/>padding"] ~~~ C["BA"] ~~~ D["Hash(M)"] ~~~ E["hash id<br/>34 = SHA-256"] ~~~ F["CC<br/>trailer"]
    end
    EM --> S["s = EM^d mod N<br/>signature = smaller of s and N - s"]
```

### ISO/IEC 9796-2 (message recovery)

Unlike every scheme above, part or all of the message lives *inside* the signature, so a
verifier can recover it from the signature alone.

```mermaid
flowchart TB
    subgraph FULL["Full recovery: message fits in the block"]
        direction LR
        F1["6A"] ~~~ F2["00 .. 00<br/>fill"] ~~~ F3["01"] ~~~ F4["M"] ~~~ F5["Hash(M)"] ~~~ F6["BC"]
    end
    subgraph PART["Partial recovery: message too long"]
        direction LR
        P1["4A"] ~~~ P2["M1<br/>recovered part"] ~~~ P3["Hash(M1 ‖ M2)"] ~~~ P4["BC"]
    end
    PART --> CLEAR["M2 is sent in the clear"]
```

> **Honesty note on section 8.** There is no reference implementation to check these against.
> X9.31 follows the published byte layout and is tested only for self-consistency. The ISO 9796-2
> code is a **simplified illustration** of full versus partial recovery. It is *not*
> byte-compatible with the standard.

---

## Comparison

| Scheme | Randomized | Security proof | Status |
|---|:---:|:---:|---|
| Textbook RSA | no | no | broken, never use |
| PKCS#1 v1.5 encryption | yes | no | legacy, padding-oracle attackable |
| OAEP (RFC 8017) | yes | yes | recommended for encryption |
| PKCS#1 v1.5 signature | no | no | acceptable if parsed strictly, common in certificates |
| RSA-PSS | yes | yes | recommended for signatures |
| RSA-KEM | yes | yes | sound, needs a proper KDF |
| X9.31 | no | no | superseded by PSS |
| ISO 9796-2 | varies | limited | niche, message recovery |

## Corrections to common claims

- **ANSI X9.31 is a signature padding scheme, not an encryption one.** It is not "the old
  banking encryption padding", and it is not the origin of Bleichenbacher-style attacks. Those
  target PKCS#1 v1.5 *encryption*.
- **"PKCS#1 v1.5 is insecure" is true for encryption, not uniformly for signatures.** v1.5
  encryption is broken by padding oracles. v1.5 signatures are still widely used and secure when
  parsed strictly, though PSS is preferred for new designs.
- **OAEP is not oracle-proof by itself.** See the Manger note in section 4.
- **The diagram you usually see is the 1994 original.** What `padding.OAEP` implements is the
  RFC 8017 variant. Sections 3 and 4 show both.

## Recommendations

```mermaid
flowchart TD
    Q["What do you need?"] --> Q1{"Encrypt or sign?"}
    Q1 -- encrypt --> Q2{"Data longer than<br/>about 190 bytes?"}
    Q2 -- "yes, or unsure" --> H["Hybrid: RSA-OAEP wraps an AES-GCM key"]
    Q2 -- "no, a short key" --> O["RSA-OAEP with SHA-256 or better"]
    Q1 -- sign --> Q3{"Must interoperate with<br/>legacy v1.5 verifiers?"}
    Q3 -- no --> P["RSA-PSS"]
    Q3 -- yes --> V["PKCS#1 v1.5 signature,<br/>verified strictly"]
    Q -.-> NEW["New design with no RSA constraint?<br/>Consider X25519, Ed25519 or ECDSA"]
```

| Use case | Use |
|---|---|
| Encrypting data with RSA | RSA-OAEP (SHA-256 or better), or better still, hybrid encryption |
| Signing with RSA | RSA-PSS |
| New designs generally | Consider X25519 and Ed25519 or ECDSA instead of RSA |
| Never | Textbook RSA, hand-rolled padding in production |

## Files

- `demo.py`: the full demo, all eight sections
- `README.md`: this file
