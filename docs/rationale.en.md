# Lateo — Cryptographic Rationale

**Version 0.1 · Living document · Document license: CC BY-SA 4.0**
**English translation of "Lateo — Rationale crittografico" v0.1**

> Companion to the *Vision* and the *Threat Model*. This document explains **why**
> every algorithm sits where it does. If a choice changes, this page changes too:
> it is the public diary of our cryptographic decisions.

---

# Part I — For non-specialists

## The question we answer

Modern cryptography works: today, no one reads well-encrypted messages. But all
protection rests on mathematical problems we believe to be hard — and history
teaches that "hard" is not a final word. Quantum computers are advancing, and
artificial intelligence has begun finding weaknesses mathematicians had not seen.
No one can promise you that today's algorithm will be safe in twenty years. We
make no such promise: **we design so that you don't have to guess which algorithm
will endure**.

## The central idea: three makers, not one

Imagine three safes from three different makers, with mechanisms that have nothing
in common. The contents open only with all three keys together. If tomorrow
someone discovers how to crack one maker, the other two safes stay shut.

That is what we do with algorithms: every conversation combines cryptographic
schemes from different families, chosen because no one has ever defeated them in
decades of attempts. To read your messages, an adversary would have to beat every
family at once. We know of no one, today, who can.

## Why we prefer "old" algorithms

In cryptography, novelty is not a virtue: it is a risk. An algorithm published
last year has had few eyes on it; one that has held since 1978 has survived
thousands of attacks. That is why our main criterion is **time spent under attack
without yielding**, not the fashion of the moment.

## Why we don't sign messages

A digital signature proves who wrote something. We use it only on keys, to
recognize contacts. Never on messages: so no one — not even us, not even a court —
can prove that you wrote a message. This is called *deniability*, and it is a
property face-to-face conversations have always had.

## Keys stay yours

All secret keys are generated on your device and never leave it. Servers see only
public keys and anonymous packets. There is no "account" to recover: your identity
is you, with your device and your backups.

## The three profiles, in one sentence each

- **Robust**: the everyday choice — veteran algorithms, combined together.
- **Paranoid**: the same machinery, with the largest sizes where they cost nothing
  in speed — for those who consider themselves targets.
- **Compliant**: the algorithms of US government standards, for organizations that
  must demonstrate compliance.

---

# Part II — Technical particulars

## 1. The method: three criteria

Every choice in this document answers three questions, in this order:

1. **Independence**: system security must survive the failure of a single
   mathematical family (assumption n°1 of the threat model). Therefore no secret
   depends on a single family.
2. **Track record**: all else equal, the scheme with more years of failed
   cryptanalysis wins. Time under attack is the best available evidence.
3. **Where the cost is paid**: maximum parameters where the cost is borne once
   (static keys, signatures on keys); established sizes where the cost is borne
   per message; parameters never deployed in production are not used, because
   they lack precisely criterion n°2.

## 2. The hybrid combiner

All profiles fuse shared secrets with a single construction:

```
root_key = HKDF-Extract(salt = transcript_hash,
             IKM = ss_1 ‖ ss_2 ‖ ss_3 ‖ algorithm_ids)
```

- The final secret is unpredictable as long as **at least one** component is: an
  AND property, the opposite of "a chain is as strong as its weakest link".
- Concatenation followed by a KDF is the most studied and most boring combiner in
  existence: we choose it on purpose. No exotic combiners, no home-grown
  constructions.
- Algorithm identifiers and the negotiation transcript enter the computation: an
  adversary cannot pass one profile off as another, nor operate downgrades.
- Concatenation order is canonical (lexicographic by algorithm ID), identical on
  both sides.
- Messages are encrypted **exactly once**, with symmetric keys derived from the
  ratchet. We do not encrypt three times: multiplicity lives in key agreement,
  not in content encryption.

## 3. Elliptic curves: X25519 and X448

**Role.** Curve-based Diffie–Hellman is the cheapest component of the system: it
gives the ratchet post-compromise security at almost no cost, and contributes a
secret independent of the post-quantum families. X25519 (RFC 7748) has the longest
deployment history and the broadest literature in its category.

**Declared limits.** A quantum computer capable of running Shor defeats both
curves: that is why the curve component is never the only one. X448, used in the
Paranoid profile, offers 224 bits of classical security against X25519's 128: it
covers possible *classical* discoveries about the curve family, not quantum ones.
We adopt it because its cost — roughly twice the CPU per operation — is irrelevant
in our protocol.

## 4. sntrup761 and sntrup1277 (NTRU Prime)

**Why NTRU and not ML-KEM in Robust and Paranoid.** ML-KEM and sntrup both belong
to the lattice area, but to distinct families: ML-KEM rests on Module-LWE, sntrup
on the NTRU problem in a quotient ring, with design choices explicitly aimed at
reducing the structural attack surface. The NTRU family dates back to 1996: the
oldest among lattice-based post-quantum schemes.

**Track record.** sntrup761 was OpenSSH's default key exchange from 2022 to 2025,
in hybrid form with X25519, and is now specified in RFC 9941 (2026). No other
non-NIST post-quantum scheme has a comparable deployment history. Even in its
authors' most conservative estimates, the cost of known attacks against sntrup761
exceeds quantum exhaustive search against AES-256.

**Sizes.** sntrup761: 1158-byte public key, 1039-byte ciphertext. sntrup1277:
2067 and 1847 bytes. Robust uses 761 (maximum track record); Paranoid uses 1277,
consistently with the IETF NTRU Prime parameter document's recommendation to adopt
the largest size the application can sustain. We excluded intermediate sizes
(e.g. sntrup1013) for lack of deployment history.

## 5. Classic McEliece

**Why.** The most conservative scheme in existence: McEliece 1978, Niederreiter
variant, on binary Goppa codes. Nearly fifty years of cryptanalysis, including
quantum attacks, without structural surprises. ISO/IEC 18033-2 standard
(amendment 2) since June 2026.

**Why it works here, where it doesn't elsewhere.** Its limit is the public key:
255 KB to 1.36 MB depending on the set. In a TLS handshake that is a serious
problem; in our architecture it is not, because the key lives in the prekey
bundle, downloaded once per contact and rotated at leisure. Ciphertexts, by
contrast, are tiny (96–240 bytes): this lets us afford a McEliece contribution
refresh at regular intervals inside the ratchet, sending only the ciphertext. The
cost is paid once, the benefit is collected forever.

**Chosen sets.** 6960119 in Robust (category 5, flagship set); 8192128 in Paranoid
(maximum available). Secret keys remain small; slow generation happens on the
client, in advance, with a prekey pool.

**Implementation backend.** For Classic McEliece we use
[libmceliece](https://lib.mceliece.org/), rather than liboqs. This is a library choice,
not an algorithm change: libmceliece is actively maintained by the authors of the
canonical implementation, is dedicated to the public domain, and exposes a small,
stable, stateless C API based on the SUPERCOP API and suitable for FFI. Version pinning
and interoperability vectors remain mandatory: the backend neither selects nor changes
the variant (`pc` or non-`pc`), the algorithm registry, or wire formats.

This migration also responds to an Open Quantum Safe decision: liboqs 0.17 disables
Classic McEliece by default and plans to remove it in 0.18 unless circumstances change,
because its integrated upstream is unmaintained and because of recent cryptanalysis
discussions. This does not amount to declaring McEliece broken. Splitting the backends
also reduces coupling: liboqs remains available for other primitives without making
them depend on its future McEliece support.

**Why not HQC in Robust.** HQC is not a drop-in McEliece replacement. Its ciphertexts
are on the order of kilobytes, rather than McEliece's few hundred bytes: substitution
would materially change ratchet costs and formats. HQC also has a much shorter public
cryptanalysis history and does not offer the same conservative profile as a construction
studied since 1978. NIST's selection of HQC as a backup algorithm and its forthcoming
FIPS 207 standardization motivate its supplemental role in Compliant, not replacement
of the Robust component.

**Declared limits.** Very few implementations beyond the reference one, no prior
deployment in mainstream messaging, discontinuous upstream maintenance in
general-purpose libraries. Mitigation: use of the canonical constant-time
implementation, vendoring, public test vectors, concentrated review on this
component.

## 6. ML-KEM-1024 and HQC (Compliant profile)

The Compliant profile exists for those who must demonstrate compliance with US
federal standards: for those organizations, "not FIPS" equals "not purchasable".
ML-KEM-1024 (FIPS 203, category 5) is therefore this profile's post-quantum
component, paired with X25519.

HQC is available as an **optional supplemental protocol**: selected by NIST in
March 2025 as a non-lattice backup, with a security reduction to the QCSD problem
alone, it awaits publication as FIPS 207 (expected in 2027). Until then it must be
labeled as such, and its presence does not change the profile's nature.

## 7. Signatures

**KEMs and signatures are distinct problems.** KEMs establish secrets; signatures
authenticate. For signatures we adopt the same AND principle as hybrid KEMs, with
*composite signatures*: sign twice, and verification requires both signatures to
be valid, with domain labels preventing their separation. This is the model
already deployed by OpenSSH for ML-DSA + Ed25519 signatures.

**Our choices.**

| Profile | Identity signature | Motivation |
|---|---|---|
| Robust | Ed25519 + SLH-DSA-192s | SLH-DSA (FIPS 205) rests solely on hash functions: no structural assumption to defeat |
| Paranoid | Ed448 + SLH-DSA-256s | Highest standardized category for hash-based signatures |
| Compliant | Ed25519 + ML-DSA-87 | ML-DSA (FIPS 204) is the standard required for compliance |

**Usage rules.**

- Signatures live **only on keys** (identity key, prekey bundle, software). Never
  on messages: message authenticity comes from ratchet MACs, and deniability stays
  intact.
- One-time prekeys are signed **in batches**: a single signature over the batch's
  Merkle root, not one per key. This way even SLH-DSA signatures, large and slow,
  weigh little.
- For software and release signing: LMS/XMSS (NIST SP 800-208), stateful
  hash-based schemes, release-side only and in a controlled environment, because
  reusing a slot compromises the key.

## 8. Symmetric cipher

**ChaCha20-Poly1305** (RFC 8439) in Robust and Paranoid; **AES-256-GCM** in
Compliant. Both with 256-bit keys: against Grover's algorithm roughly 128 bits of
security remain, a more than sufficient margin. ChaCha20 is constant-time in
software on any platform; AES-256-GCM benefits from hardware acceleration and is
the standard required in compliant environments.

Two deliberate decisions:

- **One AEAD per platform**, not per conversation: fewer code paths, a single
  nonce space to discipline.
- **No double layered encryption.** Encrypting twice with different algorithms
  doubles the nonce spaces to manage without adding measurable protection: the
  realistic risk of symmetric crypto is nonce management, and complexity increases
  it.

## 9. KDFs and hash functions

HKDF-SHA-512 for key derivation and the ratchet; SHA-512 or SHAKE256 wherever a
generic hash function is needed. Domain separation for every use (initial
agreement, combiner, ratchet chains, signatures), negotiation transcript inside
the KDF. These are primitives with decades of analysis and no new structural
assumptions.

## 10. Post-quantum inside the ratchet

Protecting only the initial agreement is not enough: if the ratchet kept renewing
itself with elliptic curves alone, an adversary recording traffic and compromising
a key would decrypt everything that followed as soon as a quantum computer became
available. The direction of the entire field — SimpleX since 2024 with sntrup761
at every ratchet step, Apple with PQ3, Signal with SPQR/Triple Ratchet since 2025 —
confirms that post-quantum renewal belongs *inside* the ratchet mechanism.

Our construction:

- **at every message**: curve DH ratchet (cheap, provides recovery after
  compromise) and KDF chain;
- **at every epoch**: sntrup encapsulation (roughly 2–4 KB depending on profile);
- **at regular intervals**: a fresh McEliece ciphertext (226–240 bytes) towards
  the bundle's public key, which is static and safely reusable for an IND-CCA KEM.

The result: per-message overhead close to current protocols, with forward secrecy
and post-compromise security valid against quantum adversaries too.

## 11. Parameter calibration

The rule, already stated in the Vision (P2), here with its concrete consequences:

| Component | Where the cost is paid | Choice |
|---|---|---|
| McEliece static key | Once, in the bundle | Maximum (6960119 / 8192128) |
| sntrup in the ratchet | Every epoch | 761 in Robust, 1277 in Paranoid |
| SLH-DSA signatures | Keys only, in batches | 192s / 256s |
| AEAD | Every message | 256 bits everywhere |
| Curves | Every message | X25519 / X448 |

Deliberate exclusions: intermediate sizes with no deployment history (sntrup1013),
schemes too young for criterion n°2 (isogeny signatures, experimental KEMs), any
parameter reduced "to save" where the cost is already amortized.

## 12. What we don't do

- We invent no primitives, combiners, or protocols: we assemble public,
  well-studied components.
- We do not encrypt content three times, nor duplicate the symmetric layer.
- We do not sign messages.
- We do not generate keys on the server.
- We do not use experimental algorithms in production profiles: they will have a
  separate, declared "lab" space.
- We do not promise absolute security: we publish threat model, limits, and open
  risks.

## 13. References

- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA): [csrc.nist.gov](https://csrc.nist.gov/publications/fips)
- NIST IR 8545 (HQC selection) and NIST IR 8547 (post-quantum migration): [csrc.nist.gov](https://csrc.nist.gov/publications/nistir)
- NIST SP 800-208 (LMS/XMSS): [csrc.nist.gov](https://csrc.nist.gov/publications/sp800)
- Classic McEliece: [classic.mceliece.org](https://classic.mceliece.org) — ISO/IEC 18033-2:2026/AMD2 standard
- libmceliece: [introduction](https://lib.mceliece.org/), [API](https://lib.mceliece.org/api.html), [download and changelog](https://lib.mceliece.org/download.html), [public domain](https://lib.mceliece.org/license.html)
- Open Quantum Safe: [Classic McEliece status in liboqs](https://github.com/open-quantum-safe/liboqs/blob/main/docs/algorithms/kem/classic_mceliece.md) and [20 October 2026 TSC decision](https://github.com/open-quantum-safe/tsc/blob/main/meetings/2026-10-20/minutes.md)
- NTRU Prime: [ntruprime.cr.yp.to](https://ntruprime.cr.yp.to)
- RFC 7748 (X25519/X448), RFC 8439 (ChaCha20-Poly1305), RFC 9941 (sntrup761 in SSH): [rfc-editor.org](https://www.rfc-editor.org)
- Open Quantum Safe (liboqs): [openquantumsafe.org](https://openquantumsafe.org)
- Signal: [signal.org/blog/pqxdh/](https://signal.org/blog/pqxdh/) and the SPQR/Triple Ratchet blog post
- SimpleX: [simplex.chat](https://simplex.chat) — protocol documentation and post-quantum ratchet

---

*Document to be updated at every algorithm-registry revision. Changes to the
choices motivated here require a new version with public justification.*
