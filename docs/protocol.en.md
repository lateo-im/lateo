# Lateo Protocol — Draft Specification v0.1

**Working identifier: `draft-lateo-protocol-00`**
**Status: unimplemented draft. Every detail is subject to public review.**
**Document license: CC BY-SA 4.0 · References: Vision v0.2, Threat Model v0.2, Cryptographic Rationale v0.1**
**English translation of "Lateo Protocol — Bozza di specifica v0.1"**

---

## 1. Introduction

This document describes the Lateo protocol: initial key agreement, message
ratchet, packet format and relay interaction. The protocol implements the
principles of the Vision and mitigates the threats of the Threat Model; the
motivations for individual cryptographic choices are in the Rationale.

Protocol goals:

- end-to-end confidentiality resilient to the failure of a single mathematical
  family (assumption n°1 of the Threat Model);
- forward secrecy and post-compromise security valid against quantum adversaries
  too, thanks to post-quantum renewal inside the ratchet;
- no global identity and no server-side social graph;
- contact authentication without trusting the server, via one-time links with a
  fingerprint;
- message deniability (no signatures on content);
- algorithm replaceability without format changes (agility).

## 2. Conventions

The keywords **MUST**, **MUST NOT**, **SHOULD**, **MAY** have the meaning of
RFC 2119.

- Integers: big-endian, fixed length as indicated by the field.
- Data structures: **deterministic CBOR** (RFC 8949, canonical encoding). Every
  serialized structure is immutable for identical content: two implementations
  MUST produce the same bytes.
- Generic hash: **SHA-512** (truncated to 256 bits where noted `H256(x)`).
- KDF: **HKDF-SHA-512** (RFC 5869). Every use has a distinct ASCII domain label,
  prefixed with `"lateo/v1/"`.
- Keys and secrets: raw byte strings, never text-encoded inside binary structures.

## 3. Actors and architecture

- **Client**: generates and holds all private keys; performs agreement, ratchet,
  encryption and verification.
- **Relay**: hosts unidirectional opaque queues. Does not authenticate users,
  holds no directory, sees no content. Can be operated by anyone.
- **Prekey directory**: service (possibly on the same relay) hosting signed public
  bundles. Removes each one-time prekey upon first download.
- **One-time link**: out-of-band contact vector (QR, textual link, NFC).

Every one-to-one relationship consists of **two unidirectional queues** (A→B and
B→A), possibly on different relays. The server knows only queue identifiers.

## 4. Identities and profiles

### 4.1 Per-contact identity

Every user generates **a distinct identity for every contact**. An identity
comprises, according to profile:

| Component | ROBUST (0x01) | PARANOID (0x02) | COMPLIANT (0x03) |
|---|---|---|---|
| Curve (DH and ratchet) | X25519 | X448 | X25519 |
| NTRU lattice KEM | sntrup761 | sntrup1277 | — |
| NIST KEM | — | — | ML-KEM-1024 |
| Code-based KEM | Classic McEliece 6960119 | Classic McEliece 8192128 | — |
| Identity signature (composite) | Ed25519 + SLH-DSA-192s | Ed448 + SLH-DSA-256s | Ed25519 + ML-DSA-87 |
| AEAD | ChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |

The profile ID is one byte (0x01–0x03). The optional HQC-192 supplemental protocol
in the COMPLIANT profile has ID 0x10 and remains optional until FIPS 207 is
published.

### 4.2 Identity creation

At creation the client:

1. generates the signature key pairs and the static KEM keys;
2. generates an initial prekey batch (section 6);
3. publishes the bundle to the prekey directory;
4. issues the one-time link (section 5).

Changing profile requires a new identity and a new link.

## 5. One-time link and contact verification

**Physical constraint**: a McEliece key (255 KB–1.36 MB) does not fit in a QR
code. The link therefore **does not contain the keys**, but their cryptographic
commitment.

Link content (CBOR):

```
link = {
  v:        1,                 // protocol version
  profile:  0x01..0x03,        // profile ID
  relay:    "relay…",          // contact relay address
  channel:  bytes(32),         // initial channel identifier
  fp:       H256(bundle)       // fingerprint of the full bundle (32 bytes)
}
```

Contact procedure:

1. B publishes its full bundle on the indicated relay.
2. A reads the link (QR, message over another channel, etc.).
3. A downloads the bundle from the relay and **MUST verify**
   `H256(bundle) == fp`. If verification fails, contact **MUST** be aborted: the
   relay is not trusted, and the fingerprint is the anchor of authenticity.
4. A **SHOULD** additionally verify the fingerprint with B over an independent
   channel (out-of-band verification, mandatory for PARANOID profiles, recommended
   for the others): visual/verbal comparison of `fp` in base32, in groups of 5
   characters.
5. Only after verification does A start the initial agreement.

The fingerprint binds the profile: a relay cannot substitute the bundle with one
of a different profile without changing `fp`.

## 6. Prekey bundle

The published bundle contains:

```
bundle = {
  profile, version,
  ik_sig:      composite signature public keys,
  spk:         signed prekey for curve and for every profile KEM,
  spk_sig:     composite signature over (ik_sig ‖ spk ‖ profile ‖ version),
  opk_root:    Merkle root of the one-time prekey batch,
  opk_sig:     composite signature over opk_root,
  opk:         [ one-time prekeys of the batch, with Merkle path ]
}
```

Rules:

- One-time prekeys exist for curve and for sntrup/ML-KEM; **McEliece uses only the
  static key** of the bundle (generation is expensive and must be amortized;
  public-key reuse is safe for an IND-CCA KEM).
- The initial batch **SHOULD** contain at least 100 one-time prekeys per type.
- The directory **MUST** remove every one-time prekey upon first download.
- The private part of a one-time prekey stays on the client until the first
  message using it is processed.
- Rotation: the client publishes a new batch when the active one falls below 20%,
  and in any case at least every 30 days. Rotation **does not** modify existing
  sessions.

## 7. Initial agreement (hybrid, X3DH-style)

Let A be the initiator. A holds B's verified bundle and generates an ephemeral
pair `ek_A` on the profile curve.

### 7.1 DH contributions (following PQXDH)

```
DH1 = DH(ik_A_dh,  spk_B_curve)     // A's identity DH × B's signed prekey
DH2 = DH(ek_A,     ik_B_dh)         // A's ephemeral × B's identity DH
DH3 = DH(ek_A,     spk_B_curve)
DH4 = DH(ek_A,     opk_B_curve)     // if a one-time prekey is present
```

### 7.2 KEM contributions

```
(ct_s, ss_s) = Encap_sntrup(opk_B_sntrup)        // or ML-KEM in COMPLIANT
(ct_m, ss_m) = Encap_mceliece(spk_B_mceliece)    // absent in COMPLIANT
```

In COMPLIANT with HQC enabled, add `(ct_h, ss_h) = Encap_hqc(spk_B_hqc)`.

### 7.3 Combiner

```
transcript = H256( link ‖ bundle ‖ ek_A_pub ‖ ct_s ‖ ct_m [‖ ct_h] )

root_key = HKDF-Extract(
    salt = transcript,
    IKM  = DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ ss_s ‖ [ss_m] ‖ [ss_h]
           ‖ "lateo/v1/init" ‖ profile ‖ alg_ids )

ck_root, mk_0 = HKDF-Expand(root_key, "lateo/v1/ratchet-init", 64)
```

Required properties:

- Concatenation order is canonical and fixed by the profile (curve → KEMs in
  lexicographic ID order). Both sides compute the same `transcript`.
- The initiator includes in the first message: `ek_A_pub`, the ciphertexts, the
  IDs of the prekeys used, `profile` and `version`. Everything else is inside the
  encrypted envelope.
- The recipient decapsulates, recomputes `transcript` and `root_key`, and verifies
  the first message's MAC before considering the session established.
- If even a single contribution is valid, `root_key` remains unpredictable to an
  adversary who has defeated the others (AND property).

## 8. Message ratchet

The ratchet combines three mechanisms:

1. **Curve DH ratchet** (at every direction change): provides post-compromise
   security at minimal cost.
2. **Symmetric KDF chain** (at every message): single-use per-message keys,
   forward secrecy.
3. **Post-quantum renewal**:
   - at every **epoch** (initial definition: every 50 messages or 7 days,
     whichever comes first; parameter to be validated in beta): a fresh
     `(ct_s, ss_s)` towards the peer's latest sntrup/ML-KEM public key; `ss_s`
     enters the root KDF;
   - every **M epochs** (default M = 7, to be validated): a fresh McEliece
     `(ct_m, ss_m)` towards the bundle's static key, 226–240 bytes on the wire;
   - the peer's sntrup/ML-KEM public key renews through the directory at least
     every 30 days (new prekey batch).

Out-of-order messages: the client retains skipped message keys up to
`MAX_SKIP = 1000` per chain; beyond that, the session is considered
desynchronized and requires a new agreement.

## 9. Packet format

Every packet on the relay has this structure:

```
[ public header ]  = v ‖ channel_id ‖ counter          (bare minimum)
[ AEAD envelope ]  = encrypted(profile ‖ alg_ids ‖ ratchet_data ‖ payload)
[ padding       ]  = filler up to a block multiple
```

- **Profile and algorithms NEVER appear in cleartext**: they stay in the envelope.
- The AEAD uses the public header as associated data (AD).
- **Padding**: all packets are multiples of a fixed block (initial proposed value:
  4096 bytes; to be calibrated in beta against overhead and traffic).
- Ratchet control messages travel in the same envelope as user messages:
  indistinguishable to an observer.

## 10. Transport and relay

- Every queue has two distinct secrets: **write token** (to deposit) and **read
  token** (to retrieve), generated by the client owning the queue.
- The relay keeps no user state: only queue, tokens, pending blobs.
- The prekey directory removes every one-time prekey upon first download and does
  not log downloaders (a design requirement, not verifiable by the client: the real
  mitigation is that downloaded content is public and signed).
- Anti-spam: open mechanism. Options under evaluation: password-protected queues,
  expendable invitation tokens, per-queue rate limiting. **Open question n°1**
  (section 14).

## 11. Negotiation and anti-downgrade

- There is no dynamic algorithm negotiation: the profile is decided at identity
  creation and bound to the link through `fp`.
- A client receiving a first message with a profile different from its identity's
  **MUST** reject it.
- The `transcript` includes profile, algorithm IDs and registry version: any
  in-transit modification invalidates the MAC.
- Algorithm registry version changes require a new protocol version (`v`), never
  a silent in-session change.

## 12. Groups

In v0.1 groups use **pairwise fan-out**: every group message is encrypted
separately for every member on the respective one-to-one channel. There is no
shared group key: compromising one member offers no advantage beyond the direct
channel. Group-key schemes (Sender Keys or post-quantum successors) are deferred
to a later version.

## 13. Security considerations

- **RNG**: documented OS sources only; no server-side key generation; RNG failure
  is fatal and must be treated as such in tests.
- **Zeroization**: secrets and private keys erased from memory after use; ratchet
  state at rest is encrypted on the device.
- **Constant time**: all primitives from reference constant-time implementations;
  specifically libmceliece for Classic McEliece and liboqs/PQClean for other applicable
  primitives. The backend choice changes neither variants nor wire formats.
- **Prekey reuse**: forbidden client-side and directory-side; removal upon download
  is a requirement, not a suggestion.
- **No signatures on messages**: authenticity derives from ratchet MACs
  (deniability).
- **Relay compromise**: by construction reveals neither content nor relationships;
  it can only deny service or observe blobs.
- **Backup**: out-of-band, encrypted, documented; losing the device without a
  backup means losing the identity.

## 14. Open questions (to close before v0.2)

1. Relay anti-spam model and its economic sustainability.
2. Padding block size (4096 bytes proposed) and impact on traffic.
3. Ratchet parameters: messages per epoch (50), M for McEliece renewal (7),
   `MAX_SKIP` (1000): to be validated on real traffic in beta.
4. Multi-device: v0.1 follows the SimpleX constraint (one device per identity);
   alternative strategies require dedicated break-in recovery analysis.
5. Initial prekey batch size and rotation policy under load.
6. Large groups: pairwise fan-out cost beyond ~50 members.
7. Algorithm registry versioning and migration in case of urgent replacement.

## 15. Test vectors (plan)

With the first implementation the following will be published:

- Combiner KATs (known inputs → expected `root_key`) for every profile;
- Full initial-agreement KATs (mock bundles, fixed ephemerals);
- Ratchet KATs over ordered, out-of-order and skipped sequences;
- Rejection tests: wrong fingerprint, inconsistent profile, invalid composite
  signature, reused prekey, attempted downgrade.

## 16. References

- RFC 2119 (keywords), RFC 5869 (HKDF), RFC 7748 (X25519/X448),
  RFC 8439 (ChaCha20-Poly1305), RFC 8949 (CBOR), RFC 9941 (sntrup761)
- NIST FIPS 203/204/205; NIST SP 800-208; NIST IR 8545 (HQC)
- Classic McEliece: specification and reference implementation
  (classic.mceliece.org), ISO/IEC 18033-2:2026/AMD2;
  [libmceliece](https://lib.mceliece.org/) backend
- Signal: X3DH, PQXDH, Double Ratchet, SPQR/Triple Ratchet
- SimpleX: queue model and contact protocol

---

*End of draft v0.1. Comments and reviews: to be collected in the project
repository, with public justification for every substantial change.*
