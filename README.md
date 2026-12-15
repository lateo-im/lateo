# Lateo

**Messaggistica che non sa chi sei. · Messaging that doesn't know who you are.**

> *Lateo*, in latino, significa «rimango nascosto». È la promessa che facciamo alle
> conversazioni: ciò che non esiste non può essere sequestrato.

**Stato: progetto sperimentale in via di sviluppo.** Rilasci pubblici e incrementali;
chiunque può provare, testare e segnalare problemi.

## Il progetto in breve

- **Nessuna identità globale**: niente numero di telefono, email o username. Il contatto
  avviene tramite link monouso (o QR) con impronta crittografica del bundle di chiavi.
- **Nessun grafo sociale lato server**: code unidirezionali opache su relay ciechi.
  Ciò che il server non sa non può essere sequestrato.
- **Ibridi crittografici multi-famiglia**: ogni segreto condiviso deriva da almeno due
  famiglie matematiche indipendenti. Tre profili selezionabili per conversazione:
  **Robust** (predefinito), **Paranoid**, **Compliant**.
- **Post-quantum dentro il ratchet**, non solo nell'accordo iniziale.
- **Trasparenza radicale**: ogni scelta ha una motivazione pubblica.

## Documenti

| Documento | Italiano | English |
|---|---|---|
| Visione / Vision | [docs/visione.md](docs/visione.md) | [docs/vision.en.md](docs/vision.en.md) |
| Threat Model | [docs/threat-model.md](docs/threat-model.md) | [docs/threat-model.en.md](docs/threat-model.en.md) |
| Rationale crittografico / Cryptographic Rationale | [docs/rationale-crittografico.md](docs/rationale-crittografico.md) | [docs/rationale.en.md](docs/rationale.en.md) |
| Protocollo (bozza) / Protocol (draft) | [docs/protocollo.md](docs/protocollo.md) | [docs/protocol.en.md](docs/protocol.en.md) |
| Prekey PQ fresche e rotazione (proposta aperta) / Fresh PQ prekeys and rotation (open proposal) | [docs/fresh-pq-prekeys.md](docs/fresh-pq-prekeys.md) | [docs/fresh-pq-prekeys.en.md](docs/fresh-pq-prekeys.en.md) |

Ogni documento ha una **Parte I** divulgativa per utenti non tecnici e una **Parte II**
con i particolarismi tecnici.

## English summary

Lateo is an experimental messaging project: no global identities, no server-side social
graph, multi-family hybrid cryptography with three per-conversation profiles, and
post-quantum renewal inside the ratchet. All design decisions are documented publicly —
start with the [Vision](docs/vision.en.md), the [Threat Model](docs/threat-model.en.md),
the [Cryptographic Rationale](docs/rationale.en.md) and the
[Protocol draft](docs/protocol.en.md).

## Licenze

- **Codice: AGPL-3.0** (file `LICENSE`). Chi offre un servizio basato su una versione
  modificata deve pubblicarne il codice agli utenti del servizio.
- **Documentazione: CC BY-SA 4.0**.
- Marchio e asset grafici sono esclusi dalla licenza del codice.

## Contribuire

Il progetto è aperto a revisioni e segnalazioni: apri una issue nel repository.
Le verifiche esterne indipendenti (audit) saranno finanziate tramite donazioni,
senza costituire un prerequisito di rilascio.
