# Prekey post-quantistiche fresche e rotazione delle epoche — proposta di design

- **Stato:** proposta per revisione pubblica; solo design; non approvata.
- **Versione protocollo di destinazione:** v2 (proposta; il protocollo v1 resta
  congelato).
- **Base canonica:** `lateo-im/lateo` [`protocollo.md`](protocollo.md)
  (`draft-lateo-protocol-00`), [`rationale-crittografico.md`](rationale-crittografico.md)
  e Threat Model.
- **Base POC:** `lateo-im/lateo-poc` `main` a
  `2c456b6d6437b5ae71b7306169f423e7de644c44` (solo ROBUST).
- **Issue di tracciamento:** `lateo-im/lateo#3`.
- **Issue POC collegate:** `lateo-im/lateo-poc#35` (allineamento documentale) e
  `lateo-im/lateo-poc#36` (implementazione, bloccata in attesa di approvazione).
- **Ambito:** solo documentazione e decisioni proposte esplicite. Nessuna
  modifica a codice di produzione, wire format, transcript, variante
  dell'algoritmo, parametro, test, fixture o vettore pubblicato prima
  dell'approvazione esplicita di questo design.

## 1. Sintesi delle decisioni proposte

| Area | Decisione proposta |
| --- | --- |
| Versione protocollo | Introdurre il protocollo v2 con nuove etichette di dominio `lateo/v2/` e oggetti CBOR con byte grezzi. Oggetti, sessioni, transcript e vettori v1 restano congelati byte per byte. |
| Prekey PQ fresche nel ratchet | Prekey sntrup/ML-KEM monouso e fresche, generate dal client destinatario, pubblicate come lotti firmati e concatenati per hash nella directory prekey, verificate a partire da una base impegnata nel bundle di handshake e consumate una sola volta a un confine di epoca. |
| Classic McEliece | Classic McEliece resta legata a una chiave di bundle firmata di lunga durata, fissata alla sessione; in questo design non esistono prekey McEliece fresche per epoca. La variante non-`pc` 6960119 e il suo ciphertext da 194 byte restano invariati. |
| Binding di sessione | Ogni prekey appartiene al digest di identità pairwise `pid`; ogni uso è legato a `(sid, ep, n, pk_s, pk_m, ct_s, ct_m)` tramite header, dato associato AEAD ed etichetta KDF v2. |
| Rotazione delle epoche | Le epoche sono guidate dal mittente e attivate da EPOCH messaggi oppure dalla finestra temporale locale T_epoch. Ogni messaggio v2 porta `ep`; il primo messaggio di una nuova epoca porta il ciphertext e il riferimento della prekey fresca. L'attivazione avviene al commit autenticato; il ritiro cancella la chiave privata dopo l'uso e limita i lotti conservati. |
| Conservazione fuori ordine | Le prekey private pubblicate e non usate e quelle referenziate da envelope di confine in attesa restano disponibili fino all'elaborazione, entro limiti espliciti di lotto e conservazione. Dopo l'autenticazione del messaggio di confine la chiave privata viene eliminata; i messaggi successivi usano la catena del ratchet. |
| Politica di fallimento | Nessun fallback silenzioso alle chiavi statiche del bundle. Esaurimento, prekey sconosciute/scadute, rollback, replay, duplicazione e perdita falliscono in modo chiuso con errori/eventi espliciti; il recupero usa un nuovo lotto firmato, il drain dei pending o un nuovo accordo. |
| Q1/Q2 | Riaprire Q2 in modo ristretto: aggiungere un identificatore di epoca `ep` e gli identificatori delle prekey nell'header v2 e nel binding KDF (revisione esplicita richiesta). Mantenere Q1 (contratto di ritrasmissione) rinviato: la perdita di un messaggio di confine richiede comunque un nuovo accordo. |
| Sessioni esistenti e rotazione bundle | La rotazione del bundle di identità riguarda solo le sessioni future e richiede un nuovo link/fingerprint. Le sessioni esistenti seguono la catena firmata delle prekey dal proprio baseline di handshake; un bundle ruotato non modifica mai una sessione esistente. |
| Parametri | I valori POC `EPOCH = 3`, `M = 2` e i valori canonici `EPOCH = 50` (o 7 giorni), `M = 7` non vengono modificati qui. Il design è parametrico; adottare i valori canonici nel POC richiede approvazione esplicita e una decisione di versione protocollo. |
| Compatibilità e vettori | Sono previsti nuovi manifest v2 e una voce di registry; i manifest esistenti non vengono mai modificati. v1 e v2 non si aggiornano sul posto né degradano silenziosamente. |

## 2. Base, ambito e non-obiettivi

### 2.1 Stato attuale

Il protocollo v0.1 definisce l'accordo ibrido iniziale, il ratchet dei messaggi e
il bundle di prekey. La sezione 6 consente prekey monouso per curva e
sntrup/ML-KEM, mentre McEliece usa solo la chiave statica del bundle. La sezione
8 chiede un incapsulamento sntrup/ML-KEM fresco a ogni epoca verso l'ultima
chiave pubblica del peer e un ciphertext McEliece fresco ogni M epoche verso la
chiave statica del bundle. Afferma anche che la chiave pubblica sntrup/ML-KEM del
peer si rinnova tramite la directory e che la rotazione dei bundle nella
directory non modifica le sessioni esistenti.

Il POC implementa solo il profilo ROBUST. Conserva nella sessione le chiavi
pubbliche KEM del bundle (`payload.spk.sntrup` e `payload.mceliece`) e le usa per
ogni refresh del ratchet. Usa Classic McEliece 6960119 non-`pc` tramite
libmceliece, con ciphertext da 194 byte. Non pubblica prekey dopo il bundle
iniziale e non ha un identificatore di epoca esplicito sul wire. I suoi parametri
sono `EPOCH = 3` e `M = 2`.

### 2.2 Ambito

Questa proposta specifica:

- generazione, pubblicazione, autenticazione e consumo di prekey PQ fresche per
  il ratchet;
- identificatori e binding all'identità pairwise e alla sessione;
- passaggio dalle chiavi KEM statiche del bundle alle prekey fresche;
- rotazione per epoca, attivazione e ritiro;
- conservazione delle chiavi private per messaggi fuori ordine;
- perdita, replay, duplicazione, esaurimento e recupero;
- limiti di memoria e costi KEM;
- compatibilità e versionamento di transcript, wire format e vettori di test;
- piano di migrazione e matrice dei test.

### 2.3 Non-obiettivi

- Implementazione di produzione, modifiche al codice o revisione di codice di
  implementazione.
- Modificare primitive, RNG, backend nativi o la variante Classic McEliece.
- Risolvere Q1, la ritrasmissione dei messaggi o il recupero dalla perdita
  permanente.
- Storage client cifrato persistente, zeroizzazione di produzione, hardening del
  relay, anti-spam, multi-dispositivo, gruppi o ADR del production core.
- Creare tag, release o milestone.

### 2.4 Vincoli non negoziabili

- Nessuna identità globale; code pairwise unidirezionali e relay ciechi.
- Le chiavi private sono generate e conservate solo sui client.
- I messaggi non vengono mai firmati; la ripudiabilità è intenzionale. Le firme
  restano limitate a chiavi e lotti di prekey.
- Gli oggetti protocollo usano CBOR deterministico; JSON solo per il trasporto
  amministrativo del relay e i manifest dei vettori.
- La casualità di produzione resta sicura; gli hook deterministici sono solo per
  i test e non devono sostituire RNG di processo.
- Nessuna primitiva, RNG o backend viene modificato per simulare determinismo.
- I vettori archiviati/pubblicati non vengono mai alterati; i nuovi formati di
  vettori usano manifest versionati e un registry esplicito.

## 3. Ambiguità e risoluzioni proposte

### 3.1 McEliece: chiave statica del bundle o prekey PQ fresca?

**Ambiguità.** Il protocollo canonico consente Classic McEliece solo con la
chiave statica del bundle, perché la generazione è costosa e il riuso della
chiave pubblica è sicuro per un KEM IND-CCA. Il POC riusa la chiave McEliece del
bundle per ogni refresh e riusa anche la chiave sntrup del bundle. Servono
prekey fresche per il design di forward secrecy previsto, ma una coppia McEliece
fresca per epoca genererebbe e pubblicherebbe una chiave pubblica di circa 1 MB
a ogni confine di epoca.

**Decisione proposta A1.** Applicare prekey fresche monouso per epoca al KEM
reticolare usato dal profilo (sntrup761/1277 in Robust/Paranoid; ML-KEM-1024 in
Compliant). Mantenere Classic McEliece su una chiave di bundle firmata di lunga
durata, fissata tramite il proprio identificatore di chiave nella sessione e
trasportata nel bundle. Non generare chiavi McEliece per epoca e non aggiungere
voci McEliece ai lotti di prekey del ratchet.

**Motivazione.** Per ROBUST una coppia sntrup761 ha chiave pubblica da 1.158
byte e chiave segreta da 1.763 byte, quindi un lotto da 100 è praticabile.
Classic McEliece 6960119 non-`pc` ha chiave pubblica da 1.047.319 byte, chiave
segreta da 13.948 byte e ciphertext da 194 byte; generare e pubblicare una
coppia fresca per epoca per direzione per contatto dominerebbe CPU e storage
della directory. Mantenere una chiave McEliece di lunga durata preserva il
componente conservativo canonico e mantiene il costo del ciphertext a 194 byte.
Il combinatore ibrido AND include comunque, a ogni confine, due contributi
indipendenti freschi o effimeri: il ratchet DH sulla curva del protocollo e la
prekey reticolare fresca.

**Conseguenza dichiarata onestamente.** Il contributo McEliece non fornisce
forward secrecy contro la compromissione della chiave segreta McEliece di lunga
durata: un avversario che la ottenga in seguito può decapsulare i ciphertext
McEliece registrati. Forward secrecy e post-compromise security dell'ibrido
dipendono quindi dalle componenti curva e reticolare fresca. È una decisione di
revisione: se i revisori richiedono forward secrecy per famiglia anche per
McEliece, serve un design separato e un'analisi dei costi, con una nuova
versione protocollo. Non viene implementato né simulato implicitamente qui.

**Binding della chiave.** La chiave McEliece di lunga durata riceve un
identificatore esplicito
`mkid = H256("lateo/v2/mceliece-key-id" || pk)[:16]`. La sessione lo fissa
all'handshake e lo verifica a ogni refresh McEliece. La rotazione del bundle
cambia `mkid` solo per le nuove sessioni; le sessioni esistenti mantengono la
chiave fissata.

### 3.2 Scoperta e binding della "latest key" rispetto alla rotazione dei bundle

**Ambiguità.** Il testo canonico dice che la chiave pubblica sntrup/ML-KEM del
peer si rinnova tramite la directory e che la rotazione dei bundle non modifica
le sessioni esistenti. Non definisce quale chiave pubblicata sia la "latest",
come una sessione esistente la scopra senza fidarsi della directory, come venga
legata alla sessione o come la rotazione del bundle interagisca con la regola.

**Decisione proposta B1.** Separare esplicitamente due piani di rotazione:

1. **Catena di prekey del ratchet (sessioni esistenti).** Ogni identità pairwise
   pubblica una sequenza firmata e concatenata per hash di lotti di prekey del
   ratchet per ogni KEM reticolare. Il bundle di handshake impegna un baseline
   `(batch, root)` per ogni catena, e il transcript v2 lo include. Una sessione
   esistente avanza solo lungo lotti consecutivi verificati a partire da quel
   baseline. "Latest key" significa una voce non usata del lotto verificato più
   alto di questa catena, mai un campo mutabile del bundle. Ogni voce usata è
   legata alla sessione e all'epoca nell'header del messaggio e nella KDF (§5,
   §6).
2. **Rotazione del bundle di identità (solo nuove sessioni).** Ruotare il bundle
   firmato di identità (inclusi la signed prekey di handshake e la chiave
   McEliece di lunga durata) cambia il fingerprint del bundle e quindi il link di
   contatto. Le sessioni esistenti fissano le chiavi di identità, le chiavi di
   handshake e il baseline dal proprio transcript e non vengono mai modificate da
   un bundle ruotato. Le nuove sessioni devono verificare il nuovo bundle contro
   il nuovo fingerprint del link, oppure contro un futuro design esplicito di
   catena di bundle firmati, che è fuori da questo workstream.

**Conseguenza.** Il contenuto della directory è trasporto non fidato: firme,
percorsi Merkle, impegno del baseline, numeri di sequenza monotoni e catena di
root precedenti autenticano il materiale di chiave. La directory può ritardare o
negare servizio, ma non può sostituire una chiave, forgiare un lotto o riportare
un mittente sotto il baseline o sotto il lotto verificato più alto. La rotazione
del bundle non ha effetto retroattivo sulle sessioni esistenti. Quando si
pubblica un nuovo bundle firmato di identità serve un nuovo link; la rotazione
automatica dei bundle per nuovi contatti è un design separato.

### 3.3 Decisioni Q1/Q2 del precedente workstream sul ratchet

Il design precedente ha rinviato al lavoro canonico Q1 (recupero da input DH/PQ
del ratchet persi definitivamente) e Q2 (identificatore di catena/epoca sul
wire). Non devono essere riaperte silenziosamente.

**Decisione proposta C1 — Q2 entra in modo ristretto.** Ogni messaggio v2 porta
un identificatore di epoca `ep`. I messaggi di confine di epoca portano inoltre
gli identificatori di prekey `pk_s` (e `pk_m` quando si applica la schedulazione
McEliece). `ep` e gli identificatori sono nell'header autenticato, nel dato
associato AEAD e nell'input KDF `pq-ratchet` v2. Questa è una riapertura
ristretta di Q2, sottoposta a revisione esplicita. Non aggiunge un
identificatore generico di catena, un campo previous-counter o un suggerimento
di ritrasmissione.

Perché è necessario:

- un confine di epoca attivato dal tempo non può essere derivato dal contatore
  del messaggio;
- il destinatario deve decidere se un messaggio appartiene all'epoca corrente, a
  un'epoca futura dietro un confine mancante o a un'epoca vecchia la cui chiave
  privata è stata ritirata;
- il monouso delle prekey, il binding tra sessioni, la conservazione fuori
  ordine e il rifiuto di duplicati/replay richiedono un riferimento autenticato
  a epoca e prekey;
- senza `ep`, un messaggio fuori ordine dietro un confine mancante non può essere
  classificato senza inferenze ambigue da contatori e tempi.

Se i revisori rifiutano questa riapertura, il fallback è un design che elimina
l'attivazione temporale dell'epoca e deriva l'epoca solo dal contatore del
messaggio, con una storia di binding e conservazione corrispondentemente più
debole. Quell'alternativa va decisa esplicitamente, non introdotta in silenzio.

**Decisione proposta C2 — Q1 resta rinviato.** Questo design non definisce alcun
contratto di ritrasmissione dei messaggi. Se un envelope che porta un confine di
epoca o i suoi input PQ viene perso definitivamente, i messaggi successivi
dipendono dal materiale di chiave mancante: restano pending entro i limiti
esistenti e alla fine richiedono uno stato terminale esplicito, l'abbandono o un
nuovo accordo. Ripetere il fetch di una directory o pubblicare un nuovo lotto di
prekey non è ritrasmissione di messaggi. Se i revisori vogliono un recupero
guidato dalle prekey da un confine perso, serve un design canonico separato e
una nuova versione protocollo.

**Q3–Q5 invariati.** La semantica di `MAX_SKIP`, l'API di ricezione/poll che
ritorna una lista e la policy D1 pre-autenticazione del POC restano come
approvate nel design del ratchet. Questa proposta non le modifica.

### 3.4 Variante Classic McEliece e lunghezza del ciphertext

**Ambiguità.** Il POC usa Classic McEliece 6960119 **non-`pc`** con ciphertext
da 194 byte. Alcune sezioni canoniche citano ciphertext da 226–240 byte, che
corrispondono alle varianti `pc`, non alla variante implementata dal POC. Il
rationale canonico descrive inoltre i ciphertext McEliece come 96–240 byte e,
altrove, 226–240 byte.

**Decisione proposta D1.** Mantenere l'identificatore di registro
`Classic-McEliece-6960119` sulla variante non-`pc` con le dimensioni esatte
fissate dall'adapter del POC:

| Elemento | Byte |
| --- | --- |
| Chiave pubblica | 1.047.319 |
| Chiave segreta | 13.948 |
| Ciphertext | 194 |
| Segreto condiviso | 32 |

Correggere la prosa canonica di protocollo e rationale per distinguere
esplicitamente le varianti: `Classic-McEliece-6960119` non-`pc` usa ciphertext
da 194 byte, mentre le varianti `pc` usano 226–240 byte. Nessuna variante o
parametro cambia qui. Qualsiasi passaggio a una variante `pc`, o altra modifica
di variante, è un cambio di profilo/registro algoritmi che richiede
approvazione esplicita, nuova versione protocollo e nuovi vettori.

### 3.5 Profili di parametri

**Ambiguità.** Il POC usa `EPOCH = 3` e `M = 2`; la bozza canonica usa ogni 50
messaggi o 7 giorni, il primo dei due, e `M = 7`. Il documento canonico
etichetta questi come valori iniziali da validare in beta.

**Decisione proposta E1.** Il design è parametrico in `EPOCH`, `T_epoch` e `M`
(oltre ai limiti del §8). Questa proposta non cambia i valori numerici del POC
né promuove silenziosamente valori diversi. Sia il profilo canonico sia il
profilo di test del POC devono essere nominati e registrati nei manifest e nei
metadati del protocollo. Adottare i valori canonici nel POC richiede
approvazione esplicita e la decisione di versione protocollo corrispondente.
Nessun test o vettore può sostituire silenziosamente un profilo con un altro.

## 4. Oggetti proposti per il protocollo v2

### 4.1 Convenzioni

- Tutti gli oggetti protocollo sono CBOR deterministico (codifica canonica RFC
  8949) con le restrizioni del data model già usate dal POC.
- Chiavi, segreti, identificatori e ciphertext sono byte string grezze dentro
  gli oggetti protocollo. La rappresentazione esadecimale degli header del POC
  v1 resta congelata solo per v1 e non viene riusata in v2.
- Gli identificatori di algoritmo e le dimensioni provengono dal registro
  algoritmi del profilo. Versioni sconosciute, campi sconosciuti, insiemi di
  campi non esatti, lunghezze errate e identificatori di algoritmo sconosciuti
  vengono rifiutati.
- Tutte le etichette di dominio KDF v2 iniziano con `"lateo/v2/"`. Le etichette
  v1 esistenti mantengono `"lateo/v1/"`; le due versioni sono separate per
  dominio.
- Identificatori proposti usati di seguito:

| Identificatore | Definizione |
| --- | --- |
| `pid` | `H256("lateo/v2/pairwise-id" || CBOR({v, profile, alg, identity}))`, dove `identity` contiene le chiavi pubbliche di identità pairwise (`dh`, `ed`, `slh`). È un digest di identità per contatto, non un'identità globale. |
| `sid` | `H256("lateo/v2/session-id" || root)[:16]`. |
| `mkid` | `H256("lateo/v2/mceliece-key-id" || mceliece_pk)[:16]`. |
| `pk_s`, `pk_m` | Identificatori di prekey da 16 byte portati negli header dei messaggi di confine: `pk_s` per la prekey reticolare del ratchet, `pk_m` per la chiave McEliece di lunga durata fissata. |

### 4.2 Lotti di prekey del ratchet

Un lotto è pubblicato per `(pid, kem)` per il KEM reticolare del profilo. Il
primo lotto è generato prima della pubblicazione del bundle di identità. I lotti
successivi continuano la catena.

**Payload dell'header del lotto (`pq-prekey-batch`):**

```text
{
  v:        2,
  kind:     "pq-prekey-batch",
  profile:  uint,
  alg:      { algorithm registry map },
  pid:      bytes(32),
  kem:      text,              // e.g. "sntrup761", "ML-KEM-1024"
  purpose:  "ratchet",
  batch:    uint,              // 0, 1, 2, ... strettamente consecutivi per (pid, kem)
  prev_root: bytes(32),        // 32 byte nulli per il lotto 0; altrimenti root del lotto precedente
  issued_at: uint,             // secondi Unix locali al publisher, metadati firmati
  not_after: uint | absent,    // deadline di policy opzionale, metadati firmati
  count:    uint,              // 1..PREKEY_BATCH_SIZE
  root:     bytes(32)          // radice Merkle delle voci del lotto
}
```

L'header del lotto è firmato con la suite di firma composita dell'identità del
publisher con un separatore di dominio v2 dedicato sul CBOR deterministico del
payload. La firma accompagna l'header; non è una firma di messaggio.

**Voce di prekey (`pq-prekey`):**

```text
{
  v:       2,
  kind:    "pq-prekey",
  profile: uint,
  alg:     { algorithm registry map },
  pid:     bytes(32),
  kem:     text,
  batch:   uint,
  id:      bytes(16),          // identificatore casuale fresco, unico nel lotto
  pk:      bytes(public-key length for kem)
}
```

Le voci sono ordinate per `id` prima di costruire l'albero; identificatori
duplicati, lunghezze di chiave pubblica errate, `pid`/`profile`/`alg`/`kem`/
`batch` incoerenti e chiavi sconosciute vengono rifiutati. L'hashing Merkle usa
etichette versionate e specifiche per lo scopo:

```text
leaf(entry) = H256("lateo/v2/prekey-leaf/" || CBOR(entry))
node(a, b)  = H256("lateo/v2/prekey-node/" || a || b)
```

La duplicazione del nodo dispari segue la regola Merkle esistente. Queste
etichette sono separate per dominio dalle esistenti `lateo/opk-*`, così una
prova di un albero non può essere trasferita nell'altro.

**Autenticazione e freschezza.** Un verificatore che conosce le chiavi di
identità del peer dall'handshake autenticato (`pid`, `profile`, `alg`) verifica:

1. la firma composita sull'header del lotto con quelle chiavi di identità;
2. `pid`, `profile`, `alg`, `kem` e `purpose` del lotto;
3. la continuità della catena: `batch` è il numero di sequenza successivo alla
   testa verificata corrente e `prev_root` è uguale alla `root` di quella testa,
   oppure corrisponde al baseline `(batch, root)` impegnato nel bundle come
   punto di partenza;
4. il percorso Merkle della voce contro la `root` firmata e ogni campo della
   voce;
5. identificatori e timestamp rispetto alla policy; i metadati firmati non sono
   un'autorità per disponibilità o freschezza oltre la catena.

La directory è trasporto non fidato. Risponde a richieste HTTP amministrative
usando l'indirizzamento esistente basato sul canale (nessun nuovo
identificatore globale) e può servire oggetti CBOR incapsulati in JSON; gli
oggetti protocollo restano CBOR. La directory rimuove una voce scaricata come
richiesto dalla regola canonica di anti-riuso delle prekey; il protocollo
tratta quella rimozione come comportamento di trasporto best-effort e non vi
dipende mai: il destinatario applica il monouso e il mittente non riusa mai un
identificatore. Chiunque possa raggiungere la directory può comunque scaricare o
esaurire voci: è un problema di disponibilità trattato nel §7.

**Impegno del baseline.** Il bundle v2 firmato contiene, per ogni KEM reticolare
usato dal profilo, un baseline `{batch, root}` per la catena di prekey del
ratchet. La firma del bundle lo copre e il transcript di handshake v2 lo
include. Una nuova sessione inizia la verifica da quel baseline e non accetta
mai un lotto più vecchio. Un mittente può avanzare a lotti successivi lungo la
catena, un header verificato alla volta; conserva il lotto verificato più alto e
rifiuta il rollback.

### 4.3 Bundle, link e transcript v2

Il bundle v2 mantiene i componenti canonici: chiavi di identità pairwise,
signed prekey per curva e KEM del profilo, prekey monouso per l'accordo
iniziale, profilo/registro algoritmi, inbox e firma composita. Aggiunge la mappa
`pq_prekey_baseline` per ogni KEM reticolare e il binding esplicito
`mkid`/materiale di chiave per la chiave McEliece di lunga durata. I nomi esatti
dei campi saranno finalizzati nella revisione normativa del protocollo; la
semantica richiesta è:

- `link_v2` porta `v = 2`, `profile`, `relay`, `channel` e `fp`, dove
  `fp = H256(CBOR(signed_bundle_header_v2))`.
- `fp` impegna l'header firmato del bundle, inclusi `opk_root` e
  `pq_prekey_baseline`; non calcola l'hash dell'elenco correntemente
  scaricabile delle prekey monouso o delle voci di prekey. Quelle voci sono
  autenticate contro le proprie radici firmate tramite percorsi Merkle. Questo
  risolve esplicitamente l'ambiguità tra "fingerprint del bundle completo" e
  voci di prekey soggette a rotazione.
- `transcript_v2` è
  `H256("lateo/v2/transcript" || CBOR(link_v2) || CBOR(bundle_v2) || ek_A_pub || ct_s || ct_m)`.
  Le etichette KDF di root, init, ready, chain, DH-ratchet e PQ-ratchet usano
  il prefisso `lateo/v2/` e la stessa disciplina di separazione di dominio di
  v1.
- L'handshake usa ancora le signed prekey del bundle e le prekey monouso per
  l'accordo iniziale. Le prekey fresche del ratchet prendono il controllo al
  primo confine di epoca dopo che la sessione è diventata attiva. La `spk` del
  bundle per il KEM reticolare non viene riusata per i refresh di epoca
  successivi in v2.

### 4.4 Header dei messaggi e schedulazione delle epoche

Un header di messaggio v2 ha le chiavi obbligatorie `v`, `kind`, `sid`, `n`,
`ep`. Le chiavi opzionali sono `dh`, `ct_s`, `pk_s`, `ct_m`, `pk_m`. L'insieme
delle chiavi è esatto; chiavi sconosciute vengono rifiutate. Regole di presenza:

| Campo | Presenza |
| --- | --- |
| `v` | `2` |
| `kind` | `"msg"` |
| `sid` | bytes(16), corrispondente alla sessione |
| `n` | uint64, `1..2^64-1`, contatore di invio per direzione |
| `ep` | uint64, epoca corrente del mittente; l'epoca iniziale è `0` |
| `dh` | opzionale, presente esattamente a un passo DH del ratchet come in v1 |
| `ct_s` | bytes(lunghezza ciphertext sntrup/ML-KEM), presente su un messaggio di confine che apre un'epoca |
| `pk_s` | bytes(16), presente se e solo se `ct_s` è presente; id della prekey reticolare scelta |
| `ct_m` | bytes(lunghezza ciphertext Classic McEliece; 194 per ROBUST non-`pc` 6960119), presente sulla schedulazione McEliece |
| `pk_m` | bytes(16), presente se e solo se `ct_m` è presente; id della chiave McEliece fissata |

**Confini di epoca.** Il mittente mantiene uno stato di epoca:

- L'epoca 0 inizia con la root di sessione derivata dall'handshake. Non porta di
  per sé refresh `ct_s`/`ct_m`.
- Il mittente apre l'epoca `ep + 1` al primo invio dopo che si verifica una
  delle due condizioni:
  1. ha inviato `EPOCH` messaggi nell'epoca corrente, oppure
  2. il suo orologio locale riporta che dall'apertura dell'epoca corrente sono
     trascorsi almeno `T_epoch`.
- Il primo messaggio di ogni nuova epoca `ep >= 1` DEVE portare un riferimento e
  un ciphertext di prekey reticolare fresca (`pk_s`, `ct_s`). Se
  `ep % M == 0`, porta anche il riferimento e il ciphertext McEliece (`pk_m`,
  `ct_m`).
- I messaggi che non sono di confine non portano `ct_s`, `pk_s`, `ct_m` o
  `pk_m`.
- Il mittente NON DEVE superare `EPOCH` messaggi in un'epoca. Un'epoca attivata
  dal tempo può essere più corta; un'epoca attivata dal conteggio dei messaggi
  termina prima di superare il conteggio.
- Tutti i messaggi di un'epoca portano lo stesso `ep`. `ep` aumenta esattamente
  di uno a ogni confine; non diminuisce mai e non salta un'epoca. Un messaggio
  senza prekey di confine non può aprire una nuova epoca.

**Cambio di schedulazione proposto.** Questa schedulazione v2 è diversa da
quella del POC v1, dove il refresh PQ è attaccato al messaggio il cui contatore
è un multiplo di `EPOCH`. In v2 il refresh è portato dal primo messaggio della
nuova epoca, dopo il trigger dell'epoca precedente. È un cambiamento deliberato
del wire v2, non una modifica silenziosa di v1; i vettori v1 restano congelati.
Il piano di allineamento del POC (issue #35) deve rendere esplicita la
differenza di schedulazione e la decisione sui parametri.

**Autorità del destinatario.** Il destinatario non si fida del proprio orologio
per inferire un confine di epoca. Segue l'`ep` autenticato negli header,
verifica che `ep` sia monotono e consecutivo e controlla le regole di presenza.
Sono ammesse alla classificazione diretta o pending solo l'epoca corrente
`recv_ep` e l'epoca successiva `recv_ep + 1`; un salto di epoca maggiore di uno
viene rifiutato o desincronizza secondo la policy esistente di salto eccessivo.
Un messaggio dell'epoca successiva dietro un confine mancante è classificato
come pending secondo le regole esistenti di pending limitato; un messaggio di
un'epoca la cui chiave privata o stato di catena è stato ritirato viene
rifiutato esplicitamente. I trigger temporali sono comportamento del mittente;
l'accettazione del destinatario si basa sulla struttura autenticata, mai sul
confronto di orologi.

### 4.5 Mix PQ del ratchet e binding di sessione

Su un messaggio di confine, dopo il mix DH se presente, il mix PQ v2 è:

```text
chain' = HKDF-SHA-512(
    ikm  = chain || ss_s || ss_m,
    salt = transcript_v2,
    info = "lateo/v2/pq-ratchet" || sid || n_be64 || ep_be64
           || pk_s || pk_m || ct_s || ct_m,
    L    = 32
)
```

Le componenti assenti (`ss_m`/`pk_m`/`ct_m` quando la schedulazione McEliece non
si applica) sono stringhe vuote; tutte le componenti presenti hanno dimensioni
fissate dal registro. L'header è il dato associato AEAD come in v1, ora su CBOR
deterministico con campi a byte grezzi. Le etichette message-key e chain-key
usano `lateo/v2/`.

Conseguenze del binding:

- cambiare `sid`, `n`, `ep`, `pk_s`, `pk_m`, uno dei ciphertext o la prekey
  scelta cambia l'input KDF o il dato associato e invalida l'AEAD;
- un lotto di prekey è firmato per un solo `pid` pairwise; usare una chiave di
  un altro peer, profilo, algoritmo o scopo fallisce la verifica;
- un id di prekey viene registrato con `(sid, ep)` al primo uso autenticato; un
  secondo uso in un'altra sessione o epoca viene rifiutato come riuso di
  prekey, e la cancellazione monouso della chiave privata garantisce che l'id
  non possa essere usato di nuovo;
- riprodurre un vecchio lotto firmato sotto il baseline o sotto il lotto
  verificato più alto viene rifiutato dal controllo della catena, non solo dalla
  policy.

## 5. Ciclo di vita delle prekey

### 5.1 Generazione

- Il client destinatario genera tutte le prekey private localmente. Nessun
  server o directory genera o riceve mai materiale di chiave privata.
- Alla creazione dell'identità, prima di pubblicare il bundle, il client genera
  il lotto iniziale di prekey del ratchet per ogni KEM reticolare del profilo.
  Il lotto 0 ha `prev_root = 32 byte nulli`; il suo `(batch, root)` è impegnato
  nel baseline del bundle.
- Un lotto contiene almeno `PREKEY_BATCH_SIZE` voci (default proposto 100, in
  linea con la dimensione iniziale canonica del lotto di prekey) per ogni KEM
  reticolare. Generatori, ID e casualità usano l'RNG sicuro di produzione; gli
  hook deterministici sono solo per i test al confine del client, come nel POC
  esistente.
- Il client rifornisce proattivamente quando le voci non usate scendono sotto il
  20% e comunque almeno ogni 30 giorni, e immediatamente quando un lotto è
  esaurito o un evento di recupero lo richiede. La generazione è fuori dal
  percorso critico dei messaggi ove possibile.
- Le chiavi private sono conservate con `(kem, batch, id, pk)` e metadati di
  stato: pubblicata, attiva/pending, consumata, conservata, ritirata. Lo storage
  di produzione deve essere lato client e cifrato a riposo; il POC resta in
  memoria ed è una limitazione POC accettata esplicitamente.

### 5.2 Pubblicazione e autenticazione

- Il client pubblica header firmato ed entry del lotto nella directory prekey,
  concatenati al lotto precedente tramite `prev_root` e numeri `batch`
  consecutivi. La pubblicazione è idempotente per byte firmati identici; un
  header in conflitto per lo stesso `(pid, kem, batch)` viene rifiutato.
- Un mittente conosce le chiavi di identità del peer dal transcript di
  handshake autenticato, non dalla directory. Verifica la firma composita
  sull'header del lotto con quelle chiavi e controlla `pid`, profilo,
  algoritmo, KEM, scopo, lunghezze di chiave, insieme esatto dei campi e percorsi
  Merkle.
- La directory rimuove una voce scaricata come richiesto dalla regola canonica
  di anti-riuso delle prekey, ma il protocollo non si affida mai a quella
  rimozione per riservatezza o semantica monouso. Una directory malevola può
  negare servizio o sprecare voci; non può forgiare, sostituire o riportare
  silenziosamente indietro un lotto autenticato.

### 5.3 Scoperta e selezione ("latest key")

- Ogni mittente mantiene, per `(pid, kem)`, una testa di catena verificata
  inizializzata al baseline del proprio bundle/transcript di handshake. Può
  memorizzare in cache header verificati in una finestra limitata.
- Per avanzare, il mittente richiede alla directory l'header del lotto successivo
  e lo verifica contro la catena. Non salta mai un numero di sequenza non
  verificato e non accetta mai un numero inferiore alla propria testa. Se la
  directory offre solo un lotto vecchio o discontinuo, il mittente fallisce in
  modo chiuso e riprova; non torna a una vecchia chiave del bundle.
- A un confine di epoca, il mittente richiede la voce non usata successiva
  (voce più percorso Merkle) dal lotto verificato più alto per il KEM
  reticolare e ne verifica il percorso prima dell'uso. Marca l'identificatore
  come consumato nello stato a livello di client per quel `(pid, kem)`, così
  nessuna sessione lo riusa; un elenco della directory o il suo comportamento di
  rimozione non è mai autorevole per il monouso.
- Lo stato delle prekey lato mittente è limitato ai lotti verificati attivi e
  ai riepiloghi dei lotti consumati/chiusi; non cresce con la durata della
  sessione. Se lo stato del mittente va perso, il client fallisce in modo chiuso
  e richiede un nuovo accordo o una sessione fresca invece di riusare
  identificatori.

### 5.4 Consumo e attivazione

**Mittente.**

1. A un confine, seleziona una voce di prekey fresca verificata e incapsula
   verso di essa.
2. Costruisce l'header di confine con `ep`, `pk_s`, `ct_s` (e `pk_m`/`ct_m` se
   schedulato).
3. Marca l'identificatore di prekey come consumato/prenotato nello stato del
   client prima della trasmissione in rete. Non torna mai nel pool delle voci
   non usate.
4. Esegue il commit del nuovo stato di epoca al completamento positivo
   dell'invio. Se l'esito dell'invio è ambiguo (per esempio un errore di
   trasporto dopo un possibile post sul relay), il mittente non deve
   ritrasmettere lo stesso confine con la stessa prekey o lo stesso contatore;
   la sessione entra in uno stato incerto esplicito che richiede risoluzione
   applicativa o un nuovo accordo. Non viene introdotto alcun contratto
   automatico di ritrasmissione (Q1 resta rinviato).

**Destinatario.**

1. Valida strutturalmente l'header e classifica l'epoca rispetto allo stato
   della sessione. Cerca la prekey privata per `(peer pid, kem, batch, id)`
   senza consumarla.
2. Decapsula e deriva in staging, esattamente come richiede la regola esistente
   di autenticazione prima del commit.
3. Solo dopo il successo dell'AEAD del messaggio, esegue il commit
   dell'avanzamento di epoca, lega l'id della prekey a `(sid, ep)`, lo marca
   consumato, cancella il riferimento alla chiave privata e esegue il drain
   esistente. In caso di qualsiasi fallimento, la chiave privata resta
   conservata e tutto lo stato della sessione resta invariato (a parte le
   esistenti admission di pending limitate e i relativi eventi, ove applicabili).

**Attivazione.** L'attivazione del mittente avviene quando trasmette il confine
che apre l'epoca; l'attivazione del destinatario avviene solo al commit
autenticato. Il destinatario non attiva mai un'epoca da un header non
autenticato, e un messaggio forgiato non può distruggere una prekey o far
avanzare l'epoca.

### 5.5 Ritiro e conservazione delle chiavi private

- **Prekey pubblicate non usate:** conservate finché il loro lotto è quello
  corrente o immediatamente precedente per quel `(pid, kem)`, e finché un
  envelope pending le referenzia. Per default sono conservati al massimo due
  lotti pubblicati per KEM reticolare (`PREKEY_RETENTION_BATCHES = 2`),
  mantenendo corrente e precedente per uso in volo/fuori ordine.
- **Prekey consumate:** dopo che il messaggio di confine è autenticato ed è stato
  eseguito il commit, la chiave privata viene cancellata immediatamente. I
  messaggi successivi della stessa epoca non ne hanno bisogno: il loro stato di
  catena incorpora già il segreto decapsulato. Se il messaggio di confine è
  pending perché manca un input DH/PQ precedente, la sua chiave privata resta
  conservata con l'envelope pending finché il confine viene elaborato o si
  raggiunge il limite di conservazione di pending/epoca.
- **Finestra di conservazione:** le voci non usate di un lotto superato sono
  conservate per una finestra di grazia configurabile (default proposto `7
  giorni`, in linea con la finestra temporale canonica dell'epoca) o finché
  nessun envelope pending può referenziarle, entro il limite esplicito, prendendo
  la condizione più tardiva. Senza un orologio fidato, l'avanzamento di
  epoca/lotto e i riferimenti pending fanno fede; il tempo è metadato di policy
  locale e non deve far cancellare a un destinatario una chiave mentre un
  envelope pending legittimo la referenzia ancora.
- **Limite rigido e scadenza:** la conservazione è limitata a due lotti
  pubblicati per KEM più le chiavi referenziate da envelope pending, con lo
  store pending ancora limitato dai suoi limiti esistenti. Dopo il ritiro di un
  lotto o di una chiave, un messaggio tardivo che li referenzia viene rifiutato
  con `ExpiredPrekeyError` / `UnknownPrekeyError`; il destinatario non torna
  silenziosamente a una chiave statica del bundle. La sessione può continuare a
  drenare altri messaggi; se non riesce ad avanzare, termina tramite il percorso
  esplicito esistente di desincronizzazione/abbandono e un nuovo accordo.
- **McEliece:** la chiave privata McEliece di lunga durata è del client ed è
  fissata alla sessione tramite `mkid`. Non viene ritirata per epoca in questo
  design. La rotazione a livello di bundle riguarda solo le nuove sessioni.

### 5.6 Passaggio dalle chiavi statiche del bundle

Il POC v1 usa `spk.sntrup` e `mceliece` del bundle per tutti i refresh. In v2:

- l'handshake usa ancora le chiavi iniziali del bundle e le prekey monouso per
  stabilire `root_v2` e `transcript_v2`;
- la chiave McEliece è la chiave di bundle firmata di lunga durata, fissata
  tramite `mkid` nella sessione e inclusa nel transcript iniziale;
- dopo l'handshake, la `spk.sntrup` del bundle non viene usata per i refresh del
  ratchet. L'epoca 0 usa la catena derivata; ogni confine di epoca `ep >= 1` usa
  una prekey fresca del ratchet selezionata tramite la catena firmata dei lotti;
- se non è possibile ottenere o validare una prekey reticolare fresca, il
  mittente non incapsula verso la vecchia chiave del bundle e non apre la nuova
  epoca.

## 6. Perdita, replay, duplicazione, esaurimento e recupero

| Scenario | Comportamento richiesto |
| --- | --- |
| Directory non disponibile o nessun lotto più recente | Il mittente continua a usare un lotto verificato non usato se disponibile; altrimenti si ferma prima del prossimo confine di epoca. Nessun fallback alle vecchie chiavi del bundle. I tentativi sono limitati/backoff; l'utente può abbandonare. |
| La directory serve un lotto vecchio | Rifiutato dal controllo baseline/catena monotona (`PrekeyRollbackError`); il mittente mantiene la testa verificata. |
| Firma del lotto, `pid`, profilo, alg, KEM, scopo, percorso, lunghezza o insieme di campi non validi | Rifiuto prima dell'uso (`PrekeyAuthenticationError` / `ProfileError` / `ProtocolError`); nessuna modifica allo stato della sessione. |
| Id di voce duplicato, lotto in conflitto o percorso Merkle malformato | Rifiuto; il contenuto della directory non muta mai lo stato della sessione. |
| Id di prekey riusato in un'altra sessione/epoca | Rifiuto dopo il primo uso autenticato (chiave privata cancellata/binding monouso; `PrekeyReuseError` o `UnknownPrekeyError`); nessun avanzamento di catena. |
| Replay o duplicato di un messaggio con stesso contatore/digest | Restano autorevoli i rifiuti esistenti di replay/contatore/skipped-key monouso; un tentativo forgiato fallito non distrugge lo stato KEM. |
| Messaggio di confine forgiato con id di prekey plausibile | La decapsulazione/staging può spendere lavoro limitato, ma il fallimento AEAD scarta lo staging e non consuma la chiave privata né fa avanzare l'epoca. |
| Perdita del messaggio di confine con ciphertext di prekey | I messaggi successivi di quell'epoca restano pending finché il confine arriva; se perso definitivamente, i limiti di pending/D1/conservazione portano a uno stato terminale esplicito o all'abbandono e a un nuovo accordo (Q1 rinviato; nessun contratto di ritrasmissione). |
| Esaurimento del lotto verificato del mittente | Il mittente si ferma prima di aprire una nuova epoca (`PrekeyExhaustedError`), può terminare i messaggi già nell'epoca corrente e riprova la scoperta. Il destinatario ripubblica/rifornisce un nuovo lotto firmato. Nessun fallback a chiave statica. |
| Un attaccante esaurisce le voci della directory | Solo disponibilità/DoS; il destinatario ripubblica; nessuna rottura di riservatezza o autenticità. L'anti-spam resta una questione canonica aperta. |
| Il destinatario perde lo stato delle prekey o si riavvia senza storage | La prekey sconosciuta/scaduta rifiuta il confine; nessun fallback; serve un nuovo accordo. La persistenza di produzione è un requisito di deployment, fuori dall'ambito POC. |
| Il messaggio di confine arriva fuori ordine prima di contatori precedenti | La classificazione pending esistente lo conserva solo se strutturalmente valido; la chiave privata resta conservata; il drain autenticato attiva l'epoca al proprio turno. |
| Messaggio tardivo di un'epoca/chiave ritirata | Rifiuto esplicito (`ExpiredPrekeyError` / `UnknownPrekeyError`); nessun re-keying silenzioso. |
| Disallineamento di orologio o trigger temporale | Il destinatario segue l'`ep` autenticato, non il proprio orologio. L'orologio locale del mittente controlla solo quando aprire una nuova epoca; un mittente con orologio sfasato può aprire prima, ma non saltare `ep` o riusare una prekey. |
| Esito dell'invio ambiguo | Il mittente non riusa mai prekey/contatore di confine; gestione esplicita di sessione incerta o nuovo accordo (nessun contratto di ritrasmissione). |
| Recupero dopo uno stallo | Il destinatario pubblica un lotto successivo valido; il mittente lo verifica dalla propria testa e riprende al prossimo confine di epoca nella stessa sessione; se stato o conservazione sono persi, serve un nuovo accordo. |

Famiglie di errori proposte (nomi esatti da finalizzare nell'issue di
implementazione): `PrekeyError(ProtocolError)` con varianti di autenticazione,
rollback, riuso, sconosciuta, scaduta ed esaurimento, più errori di
`EpochError` / rifiuto di versione. Le semantiche esistenti di replay,
autenticazione, overflow pending e desincronizzazione restano invariate dove si
applicano ancora.

## 7. Limiti di risorse e costi KEM

### 7.1 Parametri e default proposti

| Parametro | Valore proposto / regola | Nota |
| --- | --- | --- |
| `EPOCH` | Parametrico; bozza canonica 50 messaggi vs POC 3 | Non cambiato qui; approvazione esplicita richiesta per cambiare il POC. |
| `T_epoch` | Parametrico; bozza canonica 7 giorni; il POC non ha orologio fidato | Trigger locale del mittente; orologio iniettabile solo nei test. |
| `M` | Parametrico; bozza canonica 7 vs POC 2 | Cadenza del refresh McEliece. |
| `PREKEY_BATCH_SIZE` | Minimo 100 per KEM reticolare per lotto nel profilo di produzione | Il profilo di test POC può usarne meno solo se dichiarato nel manifest/profilo. |
| `PREKEY_REPLENISH_BELOW` | 20% non usato | Soglia canonica §6. |
| `PREKEY_BATCH_MAX_AGE` | 30 giorni | Cadenza di rotazione canonica §6. |
| `PREKEY_RETENTION_BATCHES` | 2 (corrente + precedente) per `(pid, kem)` | Limita la conservazione delle chiavi private. |
| `PREKEY_GRACE` | 7 giorni dopo la sostituzione (policy; i riferimenti pending hanno precedenza) | Hook di test per scadenza deterministica. |
| `MAX_SKIP`, `MAX_PENDING`, `MAX_REPLAY`, `MAX_EVENTS` | Invariati: 1000 per generazione/due generazioni, 64, 128, 256 | Limiti esistenti della macchina a stati. |

### 7.2 Dimensioni per il profilo ROBUST

| Componente | Chiave pubblica | Chiave segreta | Ciphertext | Segreto condiviso |
| --- | ---: | ---: | ---: | ---: |
| sntrup761 | 1.158 B | 1.763 B | 1.039 B | 32 B |
| Classic McEliece 6960119 non-`pc` | 1.047.319 B | 13.948 B | 194 B | 32 B |

Le varianti McEliece `pc` (ciphertext 226–240 byte) non sono usate. Gli altri
profili usano le dimensioni fissate dal registro e seguono le stesse formule.

### 7.3 Contabilità di memoria

- **Store privato di prekey del destinatario:** al massimo due lotti pubblicati
  per `(pid, kem)`, più le chiavi referenziate da pending che sono un
  sottoinsieme delle chiavi pubblicate, con limite:
  `2 * PREKEY_BATCH_SIZE * secret_key_bytes + metadata`.
  Per sntrup761 con 100 voci è circa
  `2 * 100 * 1.763 = 352.600` byte (circa 344 KiB) di materiale di chiave
  privata per KEM reticolare per identità pairwise, escluso l'overhead fisso
  degli oggetti Python. ML-KEM-1024 usa la dimensione di chiave segreta fissata
  dal registro; McEliece `pc` non fa parte dei lotti. Gli envelope pending
  restano limitati separatamente; nessuno store di prekey cresce con il volume
  di traffico della sessione.
- **Stato del mittente:** al massimo la finestra di catena verificata più i
  riepiloghi di consumo del lotto corrente/precedente; nessun insieme illimitato
  di tutti gli id storici di prekey. I lotti chiusi sono riepilogati e non
  possono essere selezionati di nuovo.
- **Metadati di sessione:** `send_ep`, `recv_ep`, timestamp/conteggi, binding
  epoca-prekey e stato dei timer sono a dimensione fissa per sessione; lo stato
  esistente di epoca/catena resta limitato dalle regole esistenti di
  skipped-key/pending.
- **Envelope pending:** i campi header v2 a byte grezzi aggiungono al massimo 40
  byte di materiale logico (`ep` 8 byte, `pk_s` 16, `pk_m` 16) più un piccolo
  overhead CBOR. I limiti esistenti di 72 KiB per voce e 4,5 MiB per store pieno
  dovrebbero restare validi; il test di implementazione deve ricalcolare e
  fissare la contabilità esatta con i campi v2. Non viene introdotto nessun
  nuovo campo a dimensione variabile controllato dall'attaccante.
- **Store replay/eventi/skipped-key:** limiti invariati dal design della macchina
  a stati del ratchet.

### 7.4 Costi KEM e CPU

Per direzione, a ogni confine:

- lato destinatario (fuori dal percorso dei messaggi): una keygen di prekey
  reticolare per epoca (ammortizzata su `EPOCH` messaggi; lotti pre-generati);
- lato mittente: un incapsulamento sntrup761 + una decapsulazione del
  destinatario per confine di epoca; un incapsulamento + decapsulazione
  McEliece ogni `M` epoche;
- nessuna generazione di chiavi McEliece per epoca; nessuna nuova operazione
  KEM per messaggio ordinario oltre al confine stesso;
- una verifica di percorso Merkle per voce usata (hash logaritmici) e una
  verifica della firma dell'header per ogni nuovo lotto.

Con `EPOCH = 50`, `M = 7` canonici, l'overhead medio sul wire è circa
`1.039 / 50 ≈ 20,8` byte per messaggio per il ciphertext reticolare più
`194 / (50 * 7) ≈ 0,55` byte per messaggio per McEliece, prima dei piccoli campi
di epoca e identificatori. Con `EPOCH = 3`, `M = 2` del POC l'overhead è più alto
ed è esplicitamente un profilo di test. Le decapsulazioni KEM aggregate in
ricezione per messaggio restano limitate dalla schedulazione PQ esistente: un
messaggio di confine non aggiunge più di una decapsulazione reticolare e (se
schedulata) una McEliece già contabilizzate; il limite aggregato esistente per
poll resta invariato nella forma e va ritestato dopo l'implementazione. La
ricerca e la conservazione della chiave privata non aggiungono operazioni KEM.

## 8. Compatibilità e versionamento

### 8.1 Versioni del protocollo

- v2 è una nuova versione del protocollo con `v = 2` in link, bundle,
  transcript, etichette del key schedule, oggetti di prekey e header dei
  messaggi. Gli oggetti e le etichette v1 (`lateo/v1/`) restano congelati byte
  per byte.
- Non esiste aggiornamento o downgrade silenzioso in sessione. Un
  link/bundle/sessione v2 rifiuta oggetti v1 dove le versioni devono coincidere;
  una sessione v1 termina con le regole v1 e richiede un nuovo accordo per usare
  v2. Un client v2 può opzionalmente supportare sessioni v1 come percorso di
  compatibilità separato, ma non deve reinterpretare campi v1 come campi v2.
- I link v1 esistenti restano validi per i client v1; spostare contatti
  esistenti a v2 richiede un nuovo bundle/link v2 e una nuova verifica esplicita
  secondo la procedura esistente del fingerprint. La rotazione del bundle non
  cambia mai una sessione esistente (§3.2).
- I profili di parametri sono valori nominati espliciti registrati nei metadati
  del protocollo e nei vettori. Un cambio di `EPOCH`, `T_epoch`, `M`, registro
  algoritmi, variante o profilo richiede il processo approvato di versione
  protocollo; nessuna modifica silenziosa.

### 8.2 Transcript e wire format

- Il transcript v2 ha una propria etichetta di dominio, include `link_v2`,
  `bundle_v2` (con `pq_prekey_baseline` e `mkid`), chiave effimera e ciphertext
  come specificato nel §4.3. La formula del transcript v1 è intatta.
- Gli header v2 usano byte string CBOR grezze e insiemi esatti di chiavi; le
  convenzioni esadecimali degli header v1 non vengono riusate. I nuovi campi
  sono autenticati come AAD e misti nella KDF PQ v2 (§4.5). Nessun campo v1
  viene aggiunto, rimosso o reinterpretato in v1.
- Le codifiche degli oggetti v2 non possono essere accettate dai parser v1 e
  viceversa; versione sconosciuta, kind sconosciuto o campo sconosciuto sono un
  rifiuto netto.

### 8.3 Vettori di test e manifest

- Nessun manifest esistente viene modificato, inclusi `handshake-v1.json`,
  `ratchet-v1.json`, `ratchet-v2.json` e tutti i manifest fondazionali. I
  manifest archiviati mantengono i controlli di integrità SHA-256 del registry.
- I nuovi vettori v2 sono previsti come manifest separati, provvisoriamente:
  `pq-prekey-batch-v1.json` (catena di lotti/Merkle/firma),
  `handshake-v2.json` (transcript v2 e binding del baseline) e
  `ratchet-v3.json` (epoche v2, prekey fresche, conservazione, casi di
  fallimento). Nomi finali e versione dello schema del manifest sono per la
  revisione della PR di implementazione, ma ogni manifest deve dichiarare
  versione protocollo, profilo, profilo di parametri e avviso di
  provenienza/materiale segreto.
- L'equazione di inventario del registry viene aggiornata solo nella PR di
  implementazione; i manifest attivi esistenti restano intatti fino a una
  disposizione revisionata esplicitamente (mantenere come consumer di
  compatibilità v1 o archiviare con un successore).
- Gli hook deterministici di test coprono nuova generazione di prekey, ID,
  metadati di lotto, trigger di orologio, nonce e materiale KEM registrato.
  Restano solo per i test, richiesti al confine del client ove necessario, e non
  applicano mai monkeypatch a RNG di processo né alterano librerie native. I
  round-trip KEM freschi e i vettori registrati seguono la separazione
  esistente.

## 9. Piano di migrazione

| Fase | Repository | Lavoro | Gate |
| --- | --- | --- | --- |
| 0. Design review | `lateo-im/lateo` issue #3 | Questa proposta bilingue; revisione esplicita delle decisioni del §10 | Approvazione esplicita utente/revisori; nessuna implementazione |
| 1. Aggiornamento specifica canonica | `lateo-im/lateo` | Dopo l'approvazione: aggiornare `protocollo.md` / `protocol.en.md`, rationale e piano dei vettori per il protocollo v2; risolvere la formulazione sulle dimensioni McEliece e sui profili di parametri | Design approvato; issue atomica collegata |
| 2. Piano di allineamento POC | `lateo-im/lateo-poc` issue #35 | Mappare oggetti/stato v2 sui moduli POC, coesistenza v1/v2, piano nuovi manifest, matrice test, decisioni parametri e variante | PR documentale; CI clean-checkout sulla PR docs; nessun codice |
| 3. Implementazione POC | `lateo-im/lateo-poc` issue #36 | Implementare percorsi v2, pubblicazione/scoperta prekey, stato epoca, conservazione/fallimenti, hook deterministici, nuovi manifest, test aggiornati | Approvazione esplicita di design e parametri; PR atomiche; CI clean-checkout; nessuna modifica a v1/vettori |
| 4. Migrazione default/contatti | Entrambi | Decidere quando nuove identità/sessioni usano v2 di default; le sessioni v1 terminano con v1; emettere nuovi link v2 | Approvazione separata; nessuna migrazione silenziosa |
| 5. Release / pubblicazione vettori | Entrambi | Nuovi manifest e note di rilascio solo dopo implementazione e CI; i manifest archiviati restano congelati | Autorizzazione release separata; nessuna milestone/tag ora |

Punti di contatto POC previsti per la futura issue di implementazione (non
modificati ora): `client.py` (stato epoca di sessione, lookup prekey,
validazione header, KDF/AD, staging/commit, conservazione, tassonomia errori),
`crypto_core.py` (etichette di dominio v2 e helper di firma/Merkle senza
cambiare primitive), `relay.py` (endpoint directory per lotti/entry di prekey
firmate), utility di serializzazione, hook/fixture deterministici, nuovi consumer
di vettori e voci di registry, e aggiornamenti a documentazione/roadmap.

## 10. Decisioni aperte per revisione esplicita

Il design è completo come proposta, ma l'implementazione non deve iniziare
finché ciascuna decisione seguente non è approvata o modificata esplicitamente:

1. **Protocollo v2 e separazione di dominio.** Approvare `v = 2`, etichette
   `lateo/v2/`, oggetti CBOR v2 a byte grezzi e compatibilità v1 congelata.
2. **Riapertura ristretta di Q2.** Approvare `ep` su ogni messaggio v2 e gli
   identificatori di prekey (`pk_s`, `pk_m`) in header, AAD e KDF. Confermare
   che Q1 resta rinviato senza contratto di ritrasmissione. Se Q2 viene
   rifiutato, approvare esplicitamente il fallback (epoca derivata dal contatore
   dei messaggi, nessun trigger temporale).
3. **Policy McEliece.** Confermare chiave McEliece di bundle firmata di lunga
   durata fissata tramite `mkid`, nessuna prekey McEliece per epoca e la
   limitazione onesta di forward secrecy. Approvare o rifiutare la richiesta di
   un design separato alternativo.
4. **Variante/dimensione McEliece.** Confermare il mantenimento di non-`pc`
   6960119 con ciphertext da 194 byte e la correzione della formulazione
   canonica 226–240 byte per distinguere le varianti `pc`. Nessun cambio
   implicito di variante.
5. **Profili di parametri.** Confermare che questo design non cambia né
   `EPOCH = 3`, `M = 2` del POC né 50 messaggi/7 giorni, `M = 7` canonici senza
   approvazione esplicita e decisione di versione protocollo. Approvare come sono
   nominati il profilo di test POC e il profilo di produzione canonico nei
   manifest.
6. **Semantica di rotazione del bundle.** Confermare che le sessioni esistenti
   non seguono mai un bundle di identità ruotato, che "latest key" significa la
   catena verificata di prekey del ratchet dal baseline della sessione e che le
   nuove sessioni richiedono un nuovo link/fingerprint fino a un separato design
   approvato di catena di bundle firmati.
7. **Modello directory e catena.** Confermare lotti firmati e concatenati per
   hash, impegno del baseline nel bundle/transcript, directory come trasporto
   non fidato, rimozione delle entry best-effort e i default proposti per
   lotto/conservazione (dimensione lotto 100, rifornimento al 20%, età 30 giorni,
   due lotti conservati, grazia 7 giorni).
8. **Politica di fallimento.** Confermare comportamento fail-closed senza
   fallback alle chiavi statiche del bundle, stallo del mittente
   all'esaurimento, errori espliciti unknown/expired/reuse/rollback e nuovo
   accordo quando il recupero è impossibile.
9. **Nomi esatti di campi e oggetti v2.** Approvare la semantica del §4 e
   incaricare la revisione normativa di finalizzare nomi/codifica esatti,
   incluso se `pk_m` è portato in ogni header di refresh McEliece.
10. **Confini di ambito.** Confermare che Q1, storage/zeroizzazione di
    produzione, hardening del relay, anti-spam, rotazione automatica del bundle
    e qualsiasi schema di prekey McEliece fresche restano workstream di
    follow-up separati.

## 11. Limitazioni e follow-up

- **Chiave McEliece di lunga durata (limitazione proposta):** nessuna forward
  secrecy per la sola famiglia McEliece contro la compromissione della sua
  chiave segreta di lunga durata; la sicurezza ibrida si affida alle componenti
  curva e reticolare fresca. Uno schema di prekey McEliece fresche è rinviato e
  richiederebbe un design separato e un'analisi dei costi.
- **Q1 resta rinviato:** nessun contratto di ritrasmissione; la perdita
  permanente di un confine/input di prekey resta irrecuperabile e richiede un
  nuovo accordo.
- **Disponibilità e metadati della directory:** una directory non fidata può
  negare, esaurire od osservare fetch basati sul canale; anti-spam e privacy
  dell'accesso alla directory restano questioni canoniche aperte.
- **Trigger temporali:** i timer canonici di 7/30 giorni richiedono un orologio
  client fidato; il POC non ha ancora una storia di orologio di
  produzione/persistenza. Gli hook di orologio deterministici sono solo per i
  test.
- **Persistenza e zeroizzazione POC:** la conservazione e la cancellazione
  delle chiavi private di prekey sono in memoria e best-effort; storage
  persistente cifrato e zeroizzazione forte appartengono al workstream
  production-core/ADR.
- **Implementazione non iniziata:** tutte le modifiche a wire/transcript/vettori
  sono proposte; nessun codice, test, fixture o aspettativa pubblicata è
  cambiato.
- **Nessuna validazione crittografica indipendente:** vettori generati da Lateo
  e ragionamenti di design non sostituiscono revisione indipendente o audit
  crittografico.

## 12. Riferimenti

- Bozza del protocollo Lateo: [`protocollo.md`](protocollo.md),
  [`protocol.en.md`](protocol.en.md)
- Rationale crittografico: [`rationale-crittografico.md`](rationale-crittografico.md),
  [`rationale.en.md`](rationale.en.md)
- Design della macchina a stati del ratchet (Q1–Q5, `MAX_SKIP`, stato di
  ricezione limitato): `lateo-im/lateo-poc` `docs/ratchet-state-machine.md`
- Documenti di base POC: `lateo-im/lateo-poc` `AGENTS.md`, `ROADMAP.md`,
  `README.md`
- Specifica Classic McEliece e libmceliece:
  <https://classic.mceliece.org/> e <https://lib.mceliece.org/>
- RFC 2119, RFC 5869, RFC 7748, RFC 8439, RFC 8949, RFC 9941
