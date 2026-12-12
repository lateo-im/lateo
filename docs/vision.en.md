# Lateo — Vision

**Version 0.2 · Living document · Document license: CC BY-SA 4.0**
**English translation of "Lateo — Visione" v0.2**

> *Lateo* is Latin for "I remain hidden". It is the promise we make to
> conversations: what does not exist cannot be seized.

---

# Part I — For non-specialists

## What Lateo is

Lateo is a messaging app that **does not know who you are**. No phone number,
no email, no username. To talk to someone you exchange a link or a QR code: from
that moment on, the conversation belongs to the two of you, and only to you.

Messages are encrypted on your device and decrypted on the recipient's. The server
is a simple dispatcher of anonymous packets: it does not know your contacts, it
does not know who you talk to, it does not know what you say. If it were ever
seized, there would be very little inside worth taking — because the best way to
protect information is to never have collected it.

## Why it exists

Modern messaging apps protect message content well. But two problems remain open.

**The first is metadata.** Beyond content, metadata alone represents an
unsustainable risk: who talks to whom, at what time, how often, reveals a great
deal about a person, and traditional apps build precisely that map. Lateo is
designed not to possess it at all.

**The second is the future of cryptography.** The algorithms protecting today's
communications could collapse beneath our feet: quantum computers are advancing,
and AI models have begun finding mathematical weaknesses no one had seen before.
We do not know which algorithm will give way first, nor when. Lateo answers
with a simple rule: **never trust a single algorithm**. Every conversation is
protected by several different cryptographic systems: to read it, an adversary
would have to defeat them all.

## How it works for you

- **Contacts**: no user search. You exchange a one-time link (or a QR code) with
the person you want to talk to, and verify it over a channel you already trust.
The link already contains everything needed to recognize each other: no one can
insert themselves in the middle.
- **Messages**: encrypted on your device, with keys that are born there and never
leave. Every message has the same size, so anyone watching the network can infer
nothing from length.
- **Three protection levels**, chosen when you create a new identity:
- **Robust** — recommended for everyone: algorithms that have withstood decades.
- **Paranoid** — for journalists, activists, and anyone who considers themselves
a sensitive target.
- **Compliant** — for organizations that must meet government standards.

The default is the right one for almost everyone: you do not need to understand
cryptography to be well protected.

## What we promise — and what we don't

We promise that your messages will remain unreadable to those who run the servers,
to those who intercept the network, and — as far as today's science allows us to
design — to those who one day will try to decrypt them with quantum computers or
new mathematical discoveries.

We cannot promise the impossible: if your phone is infected and someone reads
your screen, no app can save you. Anyone watching your connection can see *that*
you communicate, not with whom or what. If you lose your device without a backup,
you lose your identity: that is the price of having no account to recover.

## Project status

Lateo is **a product under development, still experimental for now**. Code and
documents are public and anyone can examine them. Releases are public from the
very first trial versions: you will be able to use it, test it, and tell us what
is wrong, because a product matures thanks to the people who use it. External
security reviews (*audits*) are expensive: we will fund them through donations,
without making them a condition for releasing. Until then, review happens in the
open, by anyone willing to look. We prefer to tell you plainly rather than promise
certifications we do not have.

---

# Part II — Technical particulars

## 1. Context

The post-quantum transition is under way (NIST FIPS 203/204/205), but the
algorithms the world is adopting — ML-KEM and ML-DSA — rest on a single
mathematical family: lattices. NIST itself selected HQC as a backup in 2025 for
this very reason. Cryptanalysis, meanwhile, is accelerating: in 2026 a
contribution from an AI model led to the withdrawal of the HAWK signature
candidate, and laboratories have begun privately reporting weaknesses discovered
by their most advanced models. No one knows how long each mathematical family
will hold, and some advances may happen away from the spotlight.

On top of this comes the metadata problem: an infrastructure that builds a social
graph on the server hands whoever seizes — or suborns — that server the most
precious part of conversations.

Lateo is born from two convictions:

1. **You cannot predict which algorithm will fall first; you can design so that
the fall of one is not catastrophic.**
2. **Privacy is protected by architecture, not only by cryptography: what the
server does not know cannot be seized.**

## 2. Architecture at a glance

- **No global identities**: no phone numbers, usernames, or directories. Every
relationship is a pair of unidirectional opaque queues on blind relays (the
SimpleX model). Contact happens only through one-time links embedding the
public keys: fingerprint verification is part of the protocol, not an option.
- **Three cryptographic profiles selectable per conversation**, decided at
identity creation: ROBUST (default), PARANOID, COMPLIANT.
- **Multi-family hybrid KEMs everywhere**: every shared secret derives from at
least two independent mathematical families; the adversary must defeat them all.
- **Post-quantum inside the ratchet**, not only in the initial agreement: forward
secrecy also resists those recording today to decrypt tomorrow (Harvest Now,
Decrypt Later).
- **Agility by design**: versioned algorithm registry, authenticated
downgrade-resistant negotiation, extensible data formats.

## 3. Founding principles

**P1 — Diversification, not prediction.** Security rests on no single mathematical
problem. Every profile combines algorithms from different families (elliptic
curves, NTRU-type lattices, error-correcting codes): if one family falls — to
quantum computers, to cryptanalytic advances, even to undisclosed discoveries —
the shared secret still stands.

**P2 — Track record is security.** We prefer the scheme with thirty or fifty years
of failed attacks to the one with the largest theoretical margin. Parameters are
calibrated on cost: maximum where the cost is paid once (static keys, signatures
on keys), the most established size where the cost is paid per message; never
parameters no one has ever deployed in production.

**P3 — Radical transparency.** We publish the *why* of every choice: threat model,
RFC-style protocol documents, cryptographic rationale, test vectors. Trust is
built by showing the work, not by declaring it.

**P4 — Keys are born on the device and never leave it.** The server sees only
signed public keys; the client is the sole holder of cryptographic material.

**P5 — No social graphs to steal.** If the infrastructure does not know who talks
to whom, there is nothing to seize or suborn. The directory does not exist by
construction: it is not a missing feature, it is an insurance policy.

**P6 — Deniability.** No signatures on messages: authenticity is provided by the
ratchet MACs. Signatures exist only on keys (identity key, prekey bundle,
software).

**P7 — Engineering honesty.** Three primitives offer more implementation surface
than one: we use established constant-time libraries, deliberately simple
combiners (concatenation + HKDF, never exotic constructions), pinned versions,
public code review and — as soon as donations allow — independent external audits.
We state openly that the main risk is implementation, not the algorithm.

**P8 — Minimal metadata all the way down.** Fixed-size padding for every message;
profile and algorithm identifiers inside the encrypted envelope; stateless relays
treating queues as opaque blobs.

## 4. The three profiles

|  | **ROBUST** (default) | **PARANOID** | **COMPLIANT** |
| --- | --- | --- | --- |
| KEMs in the initial agreement | X25519 + sntrup761 + Classic McEliece 6960119 | X448 + sntrup1277 + Classic McEliece 8192128 | X25519 + ML-KEM-1024 (+ optional HQC-192, pending FIPS 207) |
| Identity signatures | Ed25519 + SLH-DSA-192s (hybrid) | Ed448 + SLH-DSA-256s (hybrid) | Ed25519 + ML-DSA-87 (hybrid) |
| Symmetric cipher | ChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |
| Audience | everyone | journalists, dissidents, sensitive targets | government and regulated organizations |

All profiles share: HKDF combiner with domain separation, double ratchet with
post-quantum refresh every epoch, secret keys client-side only, deniability.

- **ROBUST** bets on what has endured: NTRU (1996), McEliece (1978), Curve25519
(2005), hash-based signatures (Lamport 1979, SLH-DSA). No component born after 2014.
- **PARANOID** applies the maximum where the cost is paid once: McEliece's flagship
set, the largest sntrup size, category-5 hash-based signatures. The per-message
cost stays contained because whatever is large is static.
- **COMPLIANT** answers a concrete need: for governments and regulated companies
"not FIPS" equals "nonexistent". We therefore apply the standard, with the option
of adding HQC as a supplemental protocol not based on NIST lattices.

Changing profile means creating a new identity: a deliberate consequence of the
equation identity = cryptography.

## 5. Positioning relative to the state of the art

|  | Signal | SimpleX | **Lateo** |
| --- | --- | --- | --- |
| Identity model | phone-number directory | no identity, pairwise queues | no identity, pairwise queues |
| Post-quantum | PQXDH + Triple Ratchet | sntrup761 in the ratchet (since 2024) | multi-family hybrid in the ratchet |
| Cryptographic bet | one NIST algorithm | one non-NIST algorithm (sntrup) | **explicit per-profile diversification** |
| Selectable profiles | no | no | **yes, three profiles** |
| Decision transparency | technical documentation | public documentation and rationale | public rationale for every choice |

Lateo proposes no new algorithms: it proposes a *posture*. Assume some
mathematical family will fall without knowing which, trust none of them alone,
and make that bet selectable, documented, and verifiable.

## 6. Roadmap

1. **Founding documents**: vision, threat model, cryptographic rationale, protocol
drafts. Italian first, then English.
2. **Open proof of concept**: minimal client and relay, one profile (Robust),
public code and test vectors. Anyone can try it for free and report issues.
3. **Open beta** with the three profiles and per-conversation selection. Releases
are public and incremental as features mature: product maturity is also measured
by the people who actually use it.
4. **Independent external audit** of the cryptographic core and protocol, as soon
as donations make it possible. An important goal, but **not a release
prerequisite**: in the meantime the guarantee is continuous public code review.
5. **Full community infrastructure**: website, repository, RFC documentation and
coordinated vulnerability disclosure channels.

## 7. What Lateo is not

- **Not a finished product**: it is a product under development, still experimental
for now. Anyone using it at this stage will know, and can help improve it.
- **Not "safer than Signal"**: it is *differently* safe, with an explicit and
different bet. Everyone must be able to read it and judge.
- **No protection against compromised endpoints, ambient surveillance, or
coercion.** No app provides that. The threat model states precisely where our
protection ends.

## 8. Licenses

- Documentation: **CC BY-SA 4.0**.
- Code: **AGPL-3.0**, the same choice as Signal and SimpleX. Anyone offering a
service based on a modified version of Lateo must publish its code to the
service's users: no one can close the community's work inside a proprietary
product. Trademark and graphical assets are excluded from the code license.