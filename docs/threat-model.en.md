# Lateo — Threat Model

**Version 0.2 · Living document · Document license: CC BY-SA 4.0**
**English translation of "Lateo — Threat Model" v0.2**

> Companion to the *Vision v0.2*. Guiding principle: state precisely **what** we
> protect, **from whom**, under which **assumptions**, and — above all — **where
> our protection ends**.

---

# Part I — For non-specialists

## Who Lateo protects you from

- **From those who run the servers.** Our servers see only anonymous packets: they
  do not know who you are, who you talk to, and cannot read messages. If a server
  were seized, or its operator turned malicious, there would be almost nothing to
  hand over.
- **From network interceptors.** Anyone watching your connection sees that you are
  using Lateo, but not who you talk to or what you write. Messages all have the
  same size, leaving no clues.
- **From those recording today to decrypt tomorrow.** Some adversaries store
  today's encrypted traffic waiting for future tools capable of decrypting it. Our
  keys renew continuously and use quantum-resistant algorithms: recorded material
  remains a warehouse of unreadable data.
- **From cryptography's uncertain future.** If one of the algorithms we use should
  one day give way, the conversation stays protected by the others: no secret
  depends on a single mathematical bet.

## Who we cannot protect you from

- **From your compromised device.** If the phone has malware reading the screen or
  keyboard, encryption is useless: messages are read before being encrypted.
- **From coercion and ambient surveillance.** Microphones, cameras, physical
  threats: beyond the reach of any app.
- **From traffic-volume observation.** Whoever controls the network can notice
  *that* you communicate and *when*, even if not with whom or what. We mitigate
  this, we do not eliminate it.
- **From losing the device without a backup.** There is no account to recover:
  your identity lives only on your device and in your backups.

## If a quantum computer arrives

Most cryptography in use today (RSA, elliptic curves) would become decryptable.
Lateo also uses algorithms designed to withstand that day, and renews them
inside every conversation: not just at the beginning, when contact is first
established, but for the entire life of the chat. It is the difference between
locking the door once and continuing to change the lock.

## Our promises, in plain writing

No serious app promises "absolute security". We promise to always tell you who we
protect you from and who we don't, to publish our choices and their motivations,
and to submit the code to public review and — when donations allow — to
independent external audits.

---

# Part II — Technical particulars

## 1. Scope

This document covers the clients (messaging apps), the relays hosting the queues,
the contact protocol (one-time link/QR), the prekey mechanism and the reference
cryptographic library. It covers one-to-one and group text messaging; voice calls
and file transfer share the same base but remain out of scope in this version.

## 2. Assets and required guarantees

| Asset | Guarantee |
|---|---|
| Message content | Confidentiality against classical adversaries, future quantum ones, and AI-assisted cryptanalysis |
| Historical content | Forward secrecy: a current compromise does not decrypt the past |
| Content after a compromise | Post-compromise security via ratchet (recovery) |
| User relationships | Not deducible by the server or a network observer |
| User identities | No global identity; non-correlatable pairwise pseudonyms |
| Contact authenticity | Mandatory out-of-band verification (fingerprint in the link) |
| Author's legal position | Deniability: no signatures on messages |
| Service continuity | Reasonable availability against DoS and spam |

## 3. Actors

- **A1 — Global passive observer** (state, "collect it all"): records traffic at
  scale today, to decrypt it when means allow (HNDL).
- **A2 — Active network adversary**: man-in-the-middle, injection, modification,
  replay, negotiation downgrade attempts.
- **A3 — Malicious or coerced operator**: controls relays and prekey servers; can
  log, alter, deny service.
- **A4 — Endpoint compromise**: device malware, physical seizure, forensic analysis
  of state at rest.
- **A5 — Advanced cryptanalytic adversary**: state or industrial laboratories with
  non-public AI models; capable of defeating **one mathematical family**
  (structured lattices, codes, curves) within the data's lifetime, possibly
  *without disclosing it*.
- **A6 — Hostile contact or spammer**: abuses the contact mechanism.

## 4. Founding assumptions

These assumptions hold the entire project up. They are stated so that anyone can
judge them: they are the heart of the threat model.

1. **Single-family failure.** A5 will be able to defeat *at most one* of the
   mathematical families in use (ML-KEM/ML-DSA lattices, codes, elliptic curves),
   by quantum means or cryptanalytic advance. Consequence: every shared secret
   derives from at least two independent families; losing one leaves the secret
   unpredictable.
2. **The discovery may stay secret.** A state adversary might not publish its
   result. Consequence: nothing depends on the news of a failure — the hybrid
   protects also against those who know and do not tell.
3. **Shor-capable quantum computers within the data's lifetime.** For data that
   must remain secret beyond twenty years (governments, healthcare, journalism)
   the fall of ECC and RSA is assumed. Consequence: mandatory post-quantum
   component and continuous renewal inside the ratchet, not only in the initial
   agreement.
4. **Implementation is the weak point.** Recent history — side channels, nonce
   reuse, defective random generators — shows systems collapse more often from
   code defects than from mathematics. Consequence: established constant-time
   libraries, simple combiners, pinned versions, public test vectors, public code
   review and external audits as soon as fundable.
5. **The server is not trusted.** Everything the server knows can be seized or
   suborned. Consequence: the architecture minimizes what the server *can* know.
6. **The endpoint is the user's responsibility.** Lateo limits what a seized
   device can reveal (forward secrecy, state erasure), but does not protect against
   privileged malware or direct screen observation.

## 5. Security objectives and mechanisms

| Objective | Mechanism |
|---|---|
| Confidentiality against quantum | Post-quantum component (sntrup / ML-KEM / McEliece) in every initial agreement |
| Survival of a single-family failure | AND combiner: HKDF(ss₁‖ss₂‖ss₃‖algorithm IDs‖transcript) |
| Forward secrecy | Double ratchet + one-time prekeys + PQ refresh every epoch |
| Post-compromise security | Continuous ratchet re-keying; recovery after exposure |
| Contact anti-MITM | One-time link with embedded fingerprint; mandatory out-of-band verification |
| Anti-downgrade | Profile and algorithm IDs inside the KDF and transcript; no server-mediated negotiation |
| Metadata minimization | No global identity, opaque queues, fixed-size padding, encrypted envelope |
| Deniability | No signatures on messages; ratchet MACs only |
| Anti-replay | Nonces and counters derived from the ratchet chain |

## 6. Out of scope, stated openly

- **Privileged endpoint malware**: beyond the reach of any app.
- **Global-scale traffic analysis** (volumes, timing, presence): mitigated with
  padding and opaque queues, not solved. A global observer sees *that* you
  communicate, not *with whom or what*.
- **Physical coercion of the user.**
- **Total network blocking**: the infrastructure is distributed across independent
  relays, but does not withstand a generalized connectivity embargo.
- **Economic-scale spam**: the open-queue model exposes relays; mitigated with
  rate limiting, password-protected queues and optional addresses, but it remains
  an operational problem to manage in production.

## 7. Attack-surface analysis

### 7.1 Cryptographic surface

| Threat | Assessment | Mitigation |
|---|---|---|
| NIST lattice failure (ML-KEM/ML-DSA) | Explicit A5 scenario | Robust and Paranoid do not use them in KEMs (sntrup belongs to the distinct NTRU family); Compliant loses one component but keeps X25519 |
| NTRU/sntrup failure | Possible general lattice advance | McEliece and X25519 remain |
| Code-based failure (McEliece/HQC) | 48 years of failed attacks, not impossible | Lattice and curve components remain |
| Classical Curve25519 failure | Extremely improbable (only generic attacks known) | Post-quantum component; X448 in Paranoid (224 classical bits) |
| AES-256/ChaCha20 failure | 128-bit margin against Grover; among the most scrutinized primitives | 256-bit keys everywhere: the last line of defense |

Methodological note: profiles cover *single* family failures, which is assumption
n°1. An adversary capable of defeating two independent families *simultaneously*
would breach the system: we explicitly declare this outside our assumptions.

### 7.2 Protocol surface

- **Suite downgrade**: would require breaking the KDF, because identifiers enter
  the transcript. A peer not supporting the required profile does not establish
  the session.
- **Prekey bundle substitution by the server (A3)**: detectable through out-of-band
  link verification; bundles are signed by the identity key.
- **Message replay**: nonces and counters derive from the chain; a replay fails
  MAC verification.
- **One-time prekey reuse**: the server removes the public key upon first download;
  batch signing via Merkle root prevents selective substitution.

### 7.3 Implementation surface

- **Side channels**: reference constant-time implementations (liboqs, PQClean, the
  canonical Classic McEliece implementation); public code review and independent
  external audit as soon as fundable.
- **Random generation**: local generator failure compromises everything; only
  documented OS sources are used, and generation happens on the client, never on
  the server.
- **Nonce management**: the ratchet derives per-message keys from counters; nonce
  reuse is an implementation defect, mitigated with test vectors and fuzzing.
- **Hybrid surface**: three codebases mean more code to review. We accept this in
  exchange for the AND property; the combiner stays deliberately simple.

### 7.4 Metadata surface

- **Server (A3)**: sees opaque queues and blobs; knows neither queue ownership nor
  who talks to whom. The prekey server sees signed bundles, not the underlying
  identity.
- **Network observer (A1)**: sees connections and volumes (uniformed by padding).
  Sees neither recipients, content, nor profile, whose ID stays inside the
  encrypted envelope.
- **Profile fingerprinting**: the ID does not travel in cleartext and the suite
  cannot be deduced from packet sizes.

### 7.5 Operational surface

- **Device loss (A4)**: keys reside on the device; forward secrecy limits
  retrospective damage; recovery happens from an encrypted out-of-band backup,
  with a documented procedure.
- **Prekey rotation**: client-managed; the private part of a one-time prekey stays
  on the client until the first message is processed. Rotation does not affect
  existing sessions.
- **Relay operator subornation**: by construction insufficient to obtain content
  or relationships (Vision principles P5 and P8).

## 8. Per-profile notes

- **ROBUST**: protects the common user against A1–A4; applies assumption n°1 with
  two components outside NIST standards but with very long track records.
- **PARANOID**: for high-risk targets, with A5 as the primary adversary. Maximum
  parameters where cost is amortized; explicit warning that maximalism does not
  replace operational discipline.
- **COMPLIANT**: for organizations with regulatory constraints. The supplemental
  HQC protocol must be labeled "pending FIPS 207" until the standard is published.

## 9. Agility and incident response

- Continuous monitoring of public channels (CIRG, NIST, NSA/CISA, cryptographic
  mailing lists) as an ordinary process, not a reaction to news.
- Documented emergency playbook: algorithm replacement criteria, timelines, user
  communication, forced rotation.
- Every registry algorithm has a designated successor already evaluated.
- Releases are public and incremental from the proof of concept, each accompanied
  by open code, test vectors and an invitation to review. The independent external
  audit of the core remains a goal to be funded through donations: important, but
  not a release prerequisite.

## 10. Declared open risks

1. **McEliece in production is nearly unexplored**: the ISO standard is recent
   (June 2026), implementations beyond the reference one are few, and no mainstream
   messenger has ever deployed it. It is the component with the fewest precedents,
   and therefore the one on which we will concentrate review and testing.
2. **Quantum uncertainty**: the arrival date of a Shor-capable quantum computer is
   unknown; the project assumes it happens within the lifetime of long-secret data.
3. **AI uncertainty**: the impact of AI-assisted cryptanalysis is unpredictable;
   the project assumes it strikes one family at a time.
4. **Limited budget**: independent external reviews depend on donations. In the
   meantime mitigation is total transparency: open code, test vectors, fuzzing,
   public invitation to review.
5. **Perceived complexity of selection**: three profiles add a concept to explain;
   the default must be correct even for those who read nothing.
6. **Spam and relay economics**: open question, to be addressed in beta.

## 11. Versioning

This document is versioned together with the Vision. Any modification to the
assumptions in section 4 constitutes a major revision and requires public
justification.
