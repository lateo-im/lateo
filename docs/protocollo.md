# Lateo Protocol — Bozza di specifica v0.1

**Identificativo di lavoro: `draft-lateo-protocol-00`**
**Stato: bozza non implementata. Ogni dettaglio è soggetto a revisione pubblica.**
**Licenza del documento: CC BY-SA 4.0 · Riferimenti: Visione v0.2, Threat Model v0.2, Rationale crittografico v0.1**

---

## 1. Introduzione

Questo documento descrive il protocollo Lateo: accordo iniziale delle chiavi,
ratchet dei messaggi, formato dei pacchetti e interazione con i relay. Il
protocollo realizza i principi della Visione e mitiga le minacce del Threat Model;
le motivazioni delle singole scelte crittografiche sono nel Rationale.

Obiettivi del protocollo:

- confidenzialità end-to-end resistente alla caduta di una singola famiglia
  matematica (assunzione n°1 del Threat Model);
- forward secrecy e post-compromise security valide anche contro avversari
  quantistici, grazie al rinnovo post-quantistico dentro il ratchet;
- nessuna identità globale e nessun grafo sociale lato server;
- autenticazione del contatto senza fiducia nel server, tramite link monouso con
  impronta;
- ripudiabilità dei messaggi (nessuna firma sui contenuti);
- sostituibilità degli algoritmi senza modifiche al formato (agility).

## 2. Convenzioni

Le parole chiave **DEVE**, **NON DEVE**, **DOVREBBE**, **PUÒ** hanno il significato
di RFC 2119, tradotto in italiano.

- Interi: big-endian, lunghezza fissa indicata dal campo.
- Strutture dati: **CBOR deterministico** (RFC 8949, canonical encoding). Ogni
  struttura serializzata è immutabile a parità di contenuto: due implementazioni
  DEVONO produrre gli stessi byte.
- Hash generica: **SHA-512** (troncata a 256 bit dove indicato `H256(x)`).
- KDF: **HKDF-SHA-512** (RFC 5869). Ogni uso ha una etichetta di dominio ASCII
  distinta, prefissata da `"lateo/v1/"`.
- Chiavi e segreti: byte string grezze, mai codificate in testo dentro le
  strutture binarie.

## 3. Attori e architettura

- **Client**: genera e custodisce tutte le chiavi private; esegue accordo,
  ratchet, cifratura e verifica.
- **Relay**: ospita code unidirezionali opache. Non autentica utenti, non possiede
  directory, non vede contenuti. Può essere gestito da chiunque.
- **Directory prekey**: servizio (anche sullo stesso relay) che ospita i bundle
  pubblici firmati. Rimuove ogni prekey monouso al primo scarico.
- **Link monouso**: vettore di contatto fuori banda (QR, link testuale, NFC).

Ogni relazione 1-a-1 consiste di **due code unidirezionali** (A→B e B→A),
possibilmente su relay diversi. Il server conosce solo gli identificativi di coda.

## 4. Identità e profili

### 4.1 Identità per contatto

Ogni utente genera **un'identità distinta per ogni contatto**. Un'identità
comprende, secondo il profilo:

| Componente | ROBUST (0x01) | PARANOID (0x02) | COMPLIANT (0x03) |
|---|---|---|---|
| Curva (DH e ratchet) | X25519 | X448 | X25519 |
| KEM reticolo NTRU | sntrup761 | sntrup1277 | — |
| KEM NIST | — | — | ML-KEM-1024 |
| KEM codici | Classic McEliece 6960119 | Classic McEliece 8192128 | — |
| Firma identità (composita) | Ed25519 + SLH-DSA-192s | Ed448 + SLH-DSA-256s | Ed25519 + ML-DSA-87 |
| AEAD | ChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |

L'ID profilo è un byte (0x01–0x03). Il protocollo supplementare HQC-192 nel
profilo COMPLIANT ha ID 0x10 e resta opzionale fino alla pubblicazione di FIPS 207.

### 4.2 Creazione dell'identità

Alla creazione il client:

1. genera le coppie di chiavi di firma e le chiavi KEM statiche;
2. genera un lotto iniziale di prekey (sezione 6);
3. pubblica il bundle sulla directory prekey;
4. emette il link monouso (sezione 5).

Cambiare profilo richiede una nuova identità e un nuovo link.

## 5. Link monouso e verifica del contatto

**Vincolo fisico**: una chiave McEliece (255 KB–1,36 MB) non entra in un codice QR.
Il link **non contiene quindi le chiavi**, ma il loro impegno crittografico.

Contenuto del link (CBOR):

```
link = {
  v:        1,                 // versione protocollo
  profile:  0x01..0x03,        // ID profilo
  relay:    "relay…",          // indirizzo del relay di contatto
  channel:  bytes(32),         // identificativo del canale iniziale
  fp:       H256(bundle)       // impronta del bundle completo (32 byte)
}
```

Procedura di contatto:

1. B pubblica il proprio bundle completo sul relay indicato.
2. A legge il link (QR, messaggio su altro canale, ecc.).
3. A scarica il bundle dal relay e **DEVE verificare** `H256(bundle) == fp`.
   Se la verifica fallisce, il contatto **DEVE** essere abortito: il relay non è
  fidato, e l'impronta è l'ancora di autenticità.
4. A **DOVREBBE** inoltre verificare l'impronta con B su un canale indipendente
   (verifica fuori banda non opzionale per i profili PARANOID, raccomandata per
   gli altri): confronto visivo/verbale di `fp` in base32, a gruppi di 5 caratteri.
5. Solo dopo le verifiche A avvia l'accordo iniziale.

L'impronta lega il profilo: un relay non può sostituire il bundle con uno di
profilo diverso senza cambiare `fp`.

## 6. Prekey bundle

Il bundle pubblicato contiene:

```
bundle = {
  profile, version,
  ik_sig:      chiavi pubbliche di firma (composita),
  spk:         signed prekey per curva e per ogni KEM del profilo,
  spk_sig:     firma composita su (ik_sig ‖ spk ‖ profile ‖ version),
  opk_root:    radice di Merkle del lotto di one-time prekey,
  opk_sig:     firma composita su opk_root,
  opk:         [ prekey monouso del lotto, con percorso Merkle ]
}
```

Regole:

- Le prekey monouso esistono per curva e per sntrup/ML-KEM; **McEliece usa solo la
  chiave statica** del bundle (la generazione è costosa e va ammortizzata; il
  riuso della chiave pubblica è sicuro per un KEM IND-CCA).
- Il lotto iniziale **DOVREBBE** contenere almeno 100 prekey monouso per tipo.
- La directory **DEVE** rimuovere ogni prekey monouso al primo scarico.
- La parte privata di una prekey monouso resta sul client fino all'elaborazione
  del primo messaggio che la utilizza.
- Rotazione: il client pubblica un nuovo lotto quando quello attivo scende sotto
  il 20%, e comunque almeno ogni 30 giorni. La rotazione **non** modifica le
  sessioni esistenti.

## 7. Accordo iniziale (ibrido, stile X3DH)

Sia A l'iniziatore. A dispone del bundle verificato di B e genera una coppia
effimera `ek_A` sulla curva del profilo.

### 7.1 Contributi DH (sulla falsariga di PQXDH)

```
DH1 = DH(ik_A_dh,  spk_B_curve)     // identity DH di A × signed prekey di B
DH2 = DH(ek_A,     ik_B_dh)         // effimera di A × identity DH di B
DH3 = DH(ek_A,     spk_B_curve)
DH4 = DH(ek_A,     opk_B_curve)     // se presente una prekey monouso
```

### 7.2 Contributi KEM

```
(ct_s, ss_s) = Encap_sntrup(opk_B_sntrup)        // o ML-KEM in COMPLIANT
(ct_m, ss_m) = Encap_mceliece(spk_B_mceliece)    // assente in COMPLIANT
```

In COMPLIANT con HQC abilitato si aggiunge `(ct_h, ss_h) = Encap_hqc(spk_B_hqc)`.

### 7.3 Combinatore

```
transcript = H256( link ‖ bundle ‖ ek_A_pub ‖ ct_s ‖ ct_m [‖ ct_h] )

root_key = HKDF-Extract(
    salt = transcript,
    IKM  = DH1 ‖ DH2 ‖ DH3 ‖ [DH4] ‖ ss_s ‖ [ss_m] ‖ [ss_h]
           ‖ "lateo/v1/init" ‖ profile ‖ alg_ids )

ck_root, mk_0 = HKDF-Expand(root_key, "lateo/v1/ratchet-init", 64)
```

Proprietà richieste:

- L'ordine di concatenazione è canonico e fissato dal profilo (curva → KEM in
  ordine lessicografico di ID). I due lati calcolano lo stesso `transcript`.
- L'iniziatore include nel primo messaggio: `ek_A_pub`, i ciphertext, gli ID delle
  prekey usate, `profile` e `version`. Tutto il resto è dentro la busta cifrata.
- Il destinatario decapsula, ricalcola `transcript` e `root_key`, e verifica il
  MAC del primo messaggio prima di considerare la sessione stabilita.
- Se anche un solo contributo è valido, `root_key` resta imprevedibile per un
  avversario che abbia sconfitto gli altri (proprietà AND).

## 8. Ratchet dei messaggi

Il ratchet combina tre meccanismi:

1. **Ratchet DH su curva** (a ogni cambio di direzione): fornisce post-compromise
   security a costo minimo.
2. **Catena KDF simmetrica** (a ogni messaggio): chiavi per messaggio monouso,
   forward secrecy.
3. **Rinnovo post-quantistico**:
   - a ogni **epoca** (definizione iniziale: ogni 50 messaggi o 7 giorni, il primo
     dei due; parametro da validare in beta): nuovo `(ct_s, ss_s)` verso l'ultima
     chiave pubblica sntrup/ML-KEM del peer; `ss_s` entra nel KDF della radice;
   - ogni **M epoche** (default M = 7, da validare): nuovo `(ct_m, ss_m)` McEliece
     verso la chiave statica del bundle, 226–240 byte sul canale;
   - la chiave pubblica sntrup/ML-KEM del peer si rinnova tramite directory almeno
     ogni 30 giorni (nuovo lotto di prekey).

Messaggi fuori ordine: il client conserva le chiavi dei messaggi saltati fino a
`MAX_SKIP = 1000` per catena; oltre, la sessione si considera desincronizzata e
richiede un nuovo accordo.

## 9. Formato dei pacchetti

Ogni pacchetto sul relay ha questa struttura:

```
[ header pubblico ]  = v ‖ channel_id ‖ counter          (minimo indispensabile)
[ busta AEAD      ]  = cifrato(profile ‖ alg_ids ‖ ratchet_data ‖ payload)
[ padding         ]  = riempimento fino al multiplo di blocco
```

- Il **profilo e gli algoritmi NON compaiono mai in chiaro**: stanno nella busta.
- L'AEAD usa l'header pubblico come dato associato (AD).
- **Padding**: tutti i pacchetti sono multipli di un blocco fisso (valore
  iniziale proposto: 4096 byte; da calibrare in beta contro overhead e traffico).
- I messaggi di controllo del ratchet viaggiano nella stessa busta dei messaggi
  utente: indistinguibili per un osservatore.

## 10. Trasporto e relay

- Ogni coda ha due segreti distinti: **token di scrittura** (per depositare) e
  **token di lettura** (per prelevare), generati dal client proprietario della coda.
- Il relay non conserva stato utente: solo coda, token, blob in attesa.
- La directory prekey rimuove ogni prekey monouso al primo scarico e non registra
  chi scarica (requisito di progetto, non verificabile dal client: la mitigazione
  vera è che il contenuto scaricato è pubblico e firmato).
- Anti-spam: meccanismo aperto. Opzioni in valutazione: code protette da password,
  token di invito a esaurimento, limitazione di frequenza per coda. **Questione
  aperta n°1** (sezione 14).

## 11. Negoziazione e anti-downgrade

- Non esiste negoziazione dinamica degli algoritmi: il profilo è deciso alla
  creazione dell'identità ed è legato al link tramite `fp`.
- Un client che riceve un primo messaggio con profilo diverso da quello
  dell'identità **DEVE** rifiutarlo.
- Il `transcript` include profilo, ID algoritmi e versione del registro: qualunque
  modifica in transito invalida il MAC.
- Cambiamenti di versione del registro algoritmi richiedono una nuova versione di
  protocollo (`v`), mai una modifica silenziosa in sessione.

## 12. Gruppi

Nella v0.1 i gruppi usano **fan-out pairwise**: ogni messaggio di gruppo è
cifrato separatamente per ogni membro sul rispettivo canale 1-a-1. Non esiste
chiave di gruppo condivisa: la compromissione di un membro non offre vantaggi
ulteriori rispetto al canale diretto. Schemi con chiave di gruppo (Sender Keys o
successori post-quantistici) sono rinviati a una versione successiva.

## 13. Considerazioni di sicurezza

- **RNG**: solo sorgenti del sistema operativo documentate; nessuna generazione di
  chiavi lato server; il fallimento dell'RNG è fatale e va trattato come tale nei test.
- **Zeroizzazione**: segreti e chiavi private cancellati dalla memoria dopo l'uso;
  lo stato del ratchet a riposo è cifrato sul dispositivo.
- **Tempo costante**: tutte le primitive da implementazioni di riferimento a tempo
  costante; in particolare libmceliece per Classic McEliece e liboqs/PQClean per le
  altre primitive applicabili. La scelta del backend non modifica varianti o wire format.
- **Riuso prekey**: vietato lato client e lato directory; la rimozione allo scarico
  è un requisito, non un suggerimento.
- **Nessuna firma sui messaggi**: l'autenticità deriva dai MAC del ratchet
  (ripudiabilità).
- **Compromissione del relay**: per costruzione non rivela contenuti né relazioni;
  può solo negare servizio o osservare i blob.
- **Backup**: fuori banda, cifrato, documentato; la perdita del dispositivo senza
  backup equivale alla perdita dell'identità.

## 14. Questioni aperte (da chiudere prima della v0.2)

1. Modello anti-spam dei relay e sua sostenibilità economica.
2. Dimensione del blocco di padding (4096 byte proposti) e impatto sul traffico.
3. Parametri del ratchet: messaggi per epoca (50), M per il rinnovo McEliece (7),
   `MAX_SKIP` (1000): da validare su traffico reale in beta.
4. Multi-dispositivo: la v0.1 segue il vincolo SimpleX (un dispositivo per
   identità); strategie alternative richiedono analisi dedicata del break-in recovery.
5. Dimensione del lotto prekey iniziale e politica di rotazione sotto carico.
6. Gruppi grandi: costo del fan-out pairwise oltre ~50 membri.
7. Versionamento del registro algoritmi e migrazione in caso di sostituzione urgente.

## 15. Vettori di test (piano)

Con la prima implementazione saranno pubblicati:

- KAT del combinatore (input noti → `root_key` attesa) per ogni profilo;
- KAT dell'accordo iniziale completo (bundle fittizi, effimere fissate);
- KAT del ratchet su sequenze ordinate, fuori ordine e con skip;
- test di rifiuto: impronta errata, profilo incoerente, firma composita non valida,
  prekey riusata, downgrade tentato.

## 16. Riferimenti

- RFC 2119 (parole chiave), RFC 5869 (HKDF), RFC 7748 (X25519/X448),
  RFC 8439 (ChaCha20-Poly1305), RFC 8949 (CBOR), RFC 9941 (sntrup761)
- NIST FIPS 203/204/205; NIST SP 800-208; NIST IR 8545 (HQC)
- Classic McEliece: specifica e implementazione di riferimento (classic.mceliece.org),
  ISO/IEC 18033-2:2026/AMD2; backend [libmceliece](https://lib.mceliece.org/)
- Signal: X3DH, PQXDH, Double Ratchet, SPQR/Triple Ratchet
- SimpleX: modello a code e protocollo di contatto

---

*Fine della bozza v0.1. Commenti e revisioni: da raccogliere nel repository del
progetto, con motivazione pubblica per ogni modifica sostanziale.*
