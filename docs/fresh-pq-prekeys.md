# Prekey post-quantistiche fresche e rotazione delle epoche — proposta di design

- **Stato:** proposta per revisione pubblica; solo design; non approvata.
  Revisionata dopo i finding delle revisioni 1–3; resta in attesa di
  approvazione esplicita.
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
| Binding di sessione | Ogni prekey appartiene al digest di identità pairwise `pid`; ogni uso è legato a `(sid, ep, n, batch_s, pk_s, pk_m, ct_s, ct_m)` tramite header, dato associato AEAD ed etichetta KDF v2. |
| Rotazione delle epoche | Le epoche sono guidate dal mittente e attivate da EPOCH messaggi oppure dalla finestra temporale locale T_epoch. Ogni messaggio v2 porta `ep`; il primo messaggio di una nuova epoca porta il ciphertext, il numero di lotto `batch_s` e l'id della prekey fresca `pk_s`. L'attivazione avviene al commit autenticato; il ritiro cancella la chiave privata dopo l'uso e limita i lotti conservati. |
| Conservazione fuori ordine | Le prekey private pubblicate e non usate (lotto corrente e precedente) e quelle referenziate da envelope di confine in attesa restano disponibili fino all'elaborazione, entro un limite esplicito che copre lotti pubblicati e chiavi di lotti ritirati fissate da pending (`(2 * PREKEY_BATCH_SIZE + MAX_PENDING) * secret_key_bytes` per KEM per identità). Dopo l'autenticazione del messaggio di confine la chiave privata viene eliminata; i messaggi successivi usano la catena del ratchet. |
| Politica di fallimento | Nessun fallback silenzioso alle chiavi statiche del bundle. Esaurimento, prekey sconosciute/scadute, rollback, replay, duplicazione, esito d'invio ambiguo e perdita falliscono in modo chiuso con errori/eventi espliciti; il recupero usa un nuovo lotto firmato, il drain dei pending o un nuovo accordo. |
| Q1/Q2 | Riaprire Q2 in modo ristretto: aggiungere un identificatore di epoca `ep`, il numero di lotto della prekey `batch_s` e gli identificatori delle prekey nell'header v2 e nel binding KDF (revisione esplicita richiesta). Mantenere Q1 (contratto di ritrasmissione) rinviato: la perdita di un messaggio di confine richiede comunque un nuovo accordo. |
| Sessioni esistenti e rotazione bundle | La rotazione del bundle di identità riguarda solo le sessioni future e richiede un nuovo link/fingerprint. Le sessioni esistenti seguono la catena firmata delle prekey dal proprio baseline di handshake; un bundle ruotato non modifica mai una sessione esistente. |
| Parametri | I valori POC `EPOCH = 3`, `M = 2` e i valori della bozza canonica `EPOCH = 50` (o 7 giorni), `M = 7` non vengono modificati qui. Il design è parametrico; adottare i valori della bozza canonica nel POC richiede approvazione esplicita e una decisione di versione protocollo. |
| Compatibilità e vettori | Sono previsti nuovi manifest v2 e nuove voci di registry versionate per protocollo; i manifest esistenti non vengono mai modificati. v1 e v2 non si aggiornano sul posto né degradano silenziosamente. |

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
A ogni confine di epoca la prekey reticolare fresca contribuisce un segreto
fresco. Quando quel confine porta anche un passo DH schedulato del ratchet,
anche il contributo DH sulla curva è fresco/effimero; il DH non è garantito a
ogni confine.

**Conseguenza dichiarata onestamente.** Il contributo McEliece non fornisce
forward secrecy contro la compromissione della chiave segreta McEliece di lunga
durata: un avversario che la ottenga in seguito può decapsulare i ciphertext
McEliece registrati. Forward secrecy e post-compromise security dell'ibrido
dipendono quindi dalle componenti curva e reticolare fresca. È una decisione di
revisione: se i revisori richiedono forward secrecy per famiglia anche per
McEliece, serve un design separato e un'analisi dei costi, con una nuova
versione protocollo. Non viene implementato né simulato implicitamente qui.

**Costi e impatto dell'alternativa McEliece fresca.** Un design alternativo con
prekey McEliece fresche per epoca richiederebbe, per ogni direzione, contatto
ed epoca, una nuova chiave pubblica McEliece di circa 1.047.319 byte (ROBUST,
6960119 non-`pc`; ancora più grande in PARANOID) e una keygen McEliece lato
destinatario, contro 1.158 byte e una keygen sntrup per il design proposto: con
`EPOCH = 50` sarebbero circa 20.946 byte di sola chiave pubblica per messaggio
per direzione, oltre al costo di generazione, firma, pubblicazione e
conservazione. L'alternativa darebbe forward secrecy anche per la famiglia
codici e una componente fresca McEliece più frequente, ma richiede un design
canonico separato, una nuova versione protocollo, nuovi vettori e un'analisi
dei costi; non è richiesta da questa proposta e non viene implementata qui.

**Post-compromise security (PCS) e limite dichiarato.** Dopo una compromissione
dello stato del destinatario, le chiavi private di prekey non ancora consumate
restano esposte: il design conserva fino a `2 * PREKEY_BATCH_SIZE + MAX_PENDING`
chiavi per `(own pid, kem)` (§5.5, §7.3). Un mittente che continua a scegliere
prekey da quei lotti espone confini decapsulabili dall'avversario; la componente
PQ del ratchet si ripara quando il mittente passa a un lotto generato dopo la
compromissione. La finestra PCS ritardata è limitata in **confini** a
`2 * PREKEY_BATCH_SIZE` (al più due lotti pubblicati compromessi; le chiavi di
lotti ritirati fissate da pending possono decapsulare solo envelope già in
volo, non nuovi confini): per `ROBUST-CANONICAL-V2` (`B = 100`, `EPOCH = 50`)
al più 200 confini e circa 10.000 messaggi; per `ROBUST-POC-TEST-V2` (`B = 8`,
`EPOCH = 3`) al più 16 confini e circa 48 messaggi. Il limite in tempo non è
incondizionato: con policy temporale fidata e rotazione del lotto entro 30
giorni, il mittente passa a un lotto post-compromissione entro circa 30 giorni
più il ritardo di scoperta, e comunque non oltre `MAX_BATCH_WALK` rotazioni
(8 × 30 giorni) in condizioni normali di disponibilità; senza orologio fidato,
con directory non disponibile o con mittente offline, resta valido solo il
limite in confini e il tempo può essere illimitato. Nelle fasi in cui scrive un
solo lato il DH non si rinnova, quindi la PCS dipende anche dai lotti freschi.
Questa finestra e la rivalutazione dell'assunzione 1 e delle righe FS/PCS del
threat model sono registrate nel §11 e vanno recepite nel threat model canonico
in Fase 1.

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

**Binding dell'iniziatore (direzione responder→iniziatore).** Il baseline e
l'identità del peer non possono venire dal solo link/header del responder nella
direzione in cui il responder riceve l'iniziatore. In v2 l'iniziatore rende
disponibile al responder il proprio `link_v2` e il proprio header firmato
`bundle_header_v2` (proposta: `link_A_v2` nell'header/AAD del messaggio init; il
responder recupera e verifica il bundle firmato dalla directory usando quel
link prima di derivare la root). Il responder DEVE verificare firma e `fp` del
bundle dell'iniziatore, DEVE richiedere che `ika` nell'header init sia la chiave
DH di identità dell'iniziatore presente in quel bundle firmato, e DEVE includere
`link_A_v2`, `bundle_header_A_v2` e `ika` nel `transcript_v2` insieme a link e
header del responder. Una sessione in cui `ika` non corrisponde all'identità del
bundle, o in cui l'header/baseline dell'iniziatore manca dal transcript, viene
rifiutata (`IdentityBindingError` proposto) senza attivare la sessione. La
codifica esatta del trasporto del link/header dell'iniziatore è demandata alla
revisione normativa. La stessa lacuna esiste nell'handshake v1; v1 resta
congelato e il follow-up separato è registrato nel §11.

**Indirizzamento della directory dopo il link monouso.** Il `link_v2` del peer
contiene `relay`, `channel` e `fp`. Alla creazione della sessione, ciascun lato
fissa `peer_directory = (relay, channel, pid)` dal link firmato del peer:
l'iniziatore lo conosce dal link del responder scelto per il contatto; il
responder lo ricava dal `link_A_v2` verificato nell'handshake. Header ed entry
dei lotti del ratchet sono richiesti con l'indirizzamento esistente basato sul
canale, nell'ambito di quel `(relay, channel)` e per `(kem, batch)`, senza un
nuovo identificatore globale. Il canale non è una credenziale monouso: identifica
la directory dell'identità/generazione di bundle per la vita delle sessioni che
la usano; una rotazione del bundle produce un nuovo channel/fp/link per le nuove
sessioni. Il relay e la directory vedono il channel, i numeri di lotto, i KEM e
la frequenza delle richieste; il relay vede anche l'header dei messaggi. La
superficie di correlazione e i metadati esposti sono descritti nel §4.4.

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
il numero di lotto e l'identificatore della prekey reticolare scelta (`batch_s`,
`pk_s`), e `pk_m` quando si applica la schedulazione McEliece. `ep`, `batch_s`,
`pk_s` e `pk_m` sono nell'header autenticato, nel dato associato AEAD e
nell'input KDF `pq-ratchet` v2. Questa è una riapertura ristretta di Q2,
sottoposta a revisione esplicita. Non aggiunge un identificatore generico di
catena, un campo previous-counter o un suggerimento di ritrasmissione.

Perché è necessario:

- un confine di epoca attivato dal tempo non può essere derivato dal contatore
  del messaggio;
- il destinatario deve decidere se un messaggio appartiene all'epoca corrente, a
  un'epoca futura dietro un confine mancante o a un'epoca vecchia la cui chiave
  privata è stata ritirata;
- il monouso delle prekey, il binding tra sessioni, la conservazione fuori
  ordine e il rifiuto di duplicati/replay richiedono un riferimento autenticato
  a epoca e prekey;
- gli identificatori di prekey sono unici solo dentro un lotto, quindi lookup,
  conservazione e binding richiedono sia il numero di lotto sia l'id. La scelta
  è deliberata: mantiene le voci compatte (16 byte), consente di generare lotti
  indipendentemente senza un contatore globale per identità e rende `batch` /
  `batch_s` la chiave naturale di catena, retention e lookup; `batch_s` sul wire
  non è un effetto collaterale della riapertura di Q2 ma la conseguenza diretta
  di un id per lotto;
- senza `ep`, un messaggio fuori ordine dietro un confine mancante non può essere
  classificato senza inferenze ambigue da contatori e tempi.

Se i revisori rifiutano solo `ep`, il fallback elimina l'attivazione temporale
dell'epoca e deriva l'epoca solo dal contatore dei messaggi, con la stessa
finestra di riordino/pending di `MAX_SKIP`/`MAX_PENDING` (nessun
`EpochGapError` per epoche future e nessun trigger temporale); conservazione e
binding restano quelli esistenti, con minore tolleranza alle epoche ravvicinate
e senza politica `T_epoch`. I campi di riferimento della prekey (`batch_s`,
`pk_s`, `pk_m`) restano comunque necessari per lookup e binding deterministici.
Se vengono rifiutate tutte le aggiunte al wire, il design di prekey fresche non
può procedere sul wire v1 e richiede un redesign separato. Quell'alternativa va
decisa esplicitamente, non introdotta in silenzio.

**Decisione proposta C2 — Q1 resta rinviato.** Questo design non definisce alcun
contratto di ritrasmissione dei messaggi. Se un envelope che porta un confine di
epoca o i suoi input PQ viene perso definitivamente, i messaggi successivi
dipendono dal materiale di chiave mancante: restano pending entro i limiti
esistenti e alla fine richiedono uno stato terminale esplicito, l'abbandono o un
nuovo accordo. Ripetere il fetch di una directory o pubblicare un nuovo lotto di
prekey non è ritrasmissione di messaggi. Se i revisori vogliono un recupero
guidato dalle prekey da un confine perso, serve un design canonico separato e
una nuova versione protocollo.

**Q3–Q5: impatto dichiarato.** `MAX_SKIP`, l'API di ricezione/poll e la policy
D1 pre-autenticazione restano invariati nella forma, ma questa proposta cambia
deliberatamente la classificazione delle epoche e l'ordine dei controlli: un
messaggio con epoca futura entro `MAX_EPOCH_SKIP` viene messo in pending come i
messaggi con input mancanti; il controllo del salto di contatore D1/`MAX_SKIP`
precede la classificazione per epoca, così un confine perso con traffico
successivo porta a `DESYNCHRONIZED` dopo `MAX_SKIP` messaggi; `EpochGapError`
resta solo per epoche oltre la finestra. È una modifica v2 esplicita, non un
cambiamento silenzioso di v1, e richiede approvazione nel §10.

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

Per PARANOID il registro usa Classic McEliece 8192128 non-`pc` con ciphertext da
208 byte (variante `pc`: 240 byte); per COMPLIANT il profilo non usa Classic
McEliece (usa ML-KEM-1024 e l'eventuale HQC-192 supplementare). Le varianti `pc`
di ROBUST (6960119) hanno ciphertext da 226 byte. Le dimensioni esatte per
profilo sono fissate dal registro algoritmi.

Correggere in Fase 1, dopo approvazione, la prosa canonica e il rationale:

- `protocollo.md` / `protocol.en.md`: 226–240 byte -> distinguere ROBUST 194
  (non-`pc`) / 226 (`pc`) e PARANOID 208 (non-`pc`) / 240 (`pc`), con nota che
  COMPLIANT non usa McEliece;
- `rationale-crittografico.md` / `rationale.en.md`: 96–240 byte e 226–240 byte
  -> stesse dimensioni per variante/profilo;
- `rationale-crittografico.md` / `rationale.en.md`: «sntrup ≈ 2–4 KB per epoca»
  -> ciphertext sntrup761 1.039 B (ROBUST) e sntrup1277 1.847 B (PARANOID),
  senza arrotondamenti ambigui;
- `protocollo.md` / `protocol.en.md` §14: confermare che 100 voci, 20% e 30
  giorni sono valori iniziali di bozza da validare in beta, non parametri
  ratificati.

Nessuna di queste correzioni viene applicata ora: ricadono nella Fase 1 dopo
l'approvazione del design. Nessuna variante o parametro cambia qui. Qualsiasi
passaggio a una variante `pc`, o altra modifica di variante, è un cambio di
profilo/registro algoritmi che richiede approvazione esplicita, nuova versione
protocollo e nuovi vettori.

### 3.5 Profili di parametri

**Ambiguità.** Il POC usa `EPOCH = 3` e `M = 2`; la bozza canonica usa ogni 50
messaggi o 7 giorni, il primo dei due, e `M = 7`. Il documento canonico
etichetta questi come valori iniziali da validare in beta.

**Decisione proposta E1.** Il design è parametrico in `EPOCH`, `T_epoch` e `M`
(oltre ai limiti del §7). Questa proposta non cambia i valori numerici del POC
né promuove silenziosamente valori diversi. Sia il profilo canonico sia il
profilo di test del POC devono essere nominati e registrati nei manifest e nei
metadati del protocollo. Nomi proposti e valori esatti:

- `ROBUST-CANONICAL-V2`: `EPOCH = 50`, `T_epoch = 604800` secondi (7 giorni),
  `M = 7`, `PREKEY_BATCH_SIZE = 100`, `PREKEY_BATCH_MAX = 1000`;
- `ROBUST-POC-TEST-V2`: `EPOCH = 3`, `M = 2`, nessun trigger temporale fidato
  (`T_epoch` assente/disabilitato), `PREKEY_BATCH_SIZE = 8`, `PREKEY_BATCH_MAX = 1000`.

Gli altri profili devono dichiarare il proprio `PREKEY_BATCH_SIZE` esatto e
seguono le stesse formule. Nomi e criteri di dichiarazione restano soggetti ad
approvazione esplicita nel §10.5. I domini dei parametri sono interi fissati
dal profilo: `EPOCH >= 1`, `M >= 1`, `T_epoch >= 1` secondo; i contatori non
vanno mai in wrap (§7.1). Adottare i valori della bozza canonica nel POC
richiede approvazione esplicita e la decisione di versione protocollo
corrispondente. Nessun test o vettore può sostituire silenziosamente un profilo
con un altro. `PREKEY_GRACE` è ritirato: la conservazione lato destinatario non
dipende dall'orologio (§5.5).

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
| `pk_s` | Identificatore da 16 byte della prekey reticolare selezionata, unico nel suo lotto. |
| `batch_s` | Numero di lotto uint64 della prekey reticolare selezionata; con `pk_s` forma il riferimento inequivocabile `(batch_s, pk_s)`. |
| `pk_m` | Identificatore di chiave McEliece da 16 byte, uguale a `mkid`, portato quando il refresh McEliece è schedulato. |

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
  batch:    uint,              // 0..2^64-1, strettamente consecutivi per (pid, kem), senza wrap
  prev_root: bytes(32),        // 32 byte nulli per il lotto 0; altrimenti root del lotto precedente
  issued_at: uint,             // secondi Unix locali al publisher, metadati di policy firmati
  not_after: uint | absent,    // deadline di policy opzionale, firmata; >= issued_at se presente
  count:    uint,              // uguale a PREKEY_BATCH_SIZE di profilo e al numero di voci/foglie uniche; 1 <= count <= PREKEY_BATCH_MAX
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
duplicati, un `count` diverso dal numero di voci, lunghezze di chiave pubblica
errate, `pid`/`profile`/`alg`/`kem`/`batch` incoerenti e chiavi sconosciute
vengono rifiutati. Gli identificatori sono unici solo dentro un lotto; la coppia
`(batch, id)` è il riferimento inequivocabile. L'hashing Merkle usa etichette
versionate e specifiche per lo scopo:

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
5. identificatori, `count` e timestamp secondo la policy temporale seguente; i
   metadati firmati non sono un'autorità per disponibilità o freschezza oltre
   la catena.

**Policy temporale.** La catena firmata (`batch`, `prev_root`, baseline) è il
meccanismo autorevole di freschezza. `issued_at` e l'eventuale `not_after` sono
metadati di policy firmati, non autorità di autenticità o freschezza. Un lotto
con `not_after` presente DEVE soddisfare `not_after >= issued_at`; altrimenti è
strutturalmente non valido. Il publisher imposta i timestamp con il proprio
orologio locale. Un mittente che valuta la policy temporale locale PUÒ rifiutare
di selezionare un lotto con `not_after` nel passato (`PrekeyExpiredError`) o con
`issued_at` oltre `CLOCK_SKEW_TOLERANCE` nel futuro (`PrekeyNotYetValidError`);
DOVREBBE mantenere un timestamp high-water locale per peer e, se l'orologio
torna indietro, fallire in modo chiuso per la selezione basata sul tempo
(`ClockRegressionError` / `TimePolicyError`) senza mutare lo stato di sicurezza
della sessione. Un destinatario NON DEVE rifiutare un messaggio altrimenti
valido e autenticato solo per il proprio orologio rispetto a `issued_at` o
`not_after`, e NON DEVE cancellare una chiave privata necessaria a un messaggio
pending o fuori ordine a causa di un timestamp. Scadenza del lotto e
conservazione delle chiavi sono separate: la scadenza riguarda la nuova
selezione secondo la policy locale, mentre conservazione/cancellazione dipendono
da avanzamento dei lotti, riferimenti pending e limiti rigidi del §5.5 e §7.3.
Il destinatario non cancella mai chiavi private in base all'orologio o a
`PREKEY_GRACE`; `PREKEY_GRACE` è ritirato (§5.5). La policy temporale è
opzionale; quando un deployment non ha un orologio fidato, governano solo
l'ordine della catena e i riferimenti pending.

La directory è trasporto non fidato. Risponde a richieste HTTP amministrative
usando l'indirizzamento basato sul canale descritto nel §3.2 (`(relay, channel)`
fissato dal link del peer; richieste per `(kem, batch)`), senza un nuovo
identificatore globale, e può servire oggetti CBOR incapsulati in JSON; gli
oggetti protocollo restano CBOR. La directory rimuove una voce scaricata come
richiesto dalla regola canonica di anti-riuso delle prekey; il protocollo tratta
quella rimozione come comportamento di trasporto best-effort e non vi dipende
mai: il destinatario applica il monouso e il mittente non riusa mai un
identificatore. Gli **header** dei lotti sono oggetti separati dalle voci: la
directory li conserva anche dopo il download delle voci e per una finestra di
servizio di almeno `PREKEY_BATCH_HEADER_RETENTION` (proposta 30 giorni) e almeno
gli ultimi `MAX_BATCH_WALK` lotti, così un mittente in ritardo può verificare la
catena; questa retention è un'aspettativa di servizio non fidata, il client
applica comunque `MAX_BATCH_WALK` (§5.3). Chiunque possa raggiungere la
directory può scaricare o esaurire voci: è un problema di disponibilità trattato
nel §6 e §7; l'esaurimento delle copie in directory non equivale al consumo
autenticato delle prekey e non forza una nuova keygen (§5.1).

**Impegno del baseline.** Il bundle v2 firmato contiene, per ogni KEM reticolare
usato dal profilo, un baseline `{batch, root}` per la catena di prekey del
ratchet. La firma del bundle lo copre e il transcript di handshake v2 lo
include. Una nuova sessione inizia la verifica da quel baseline e non accetta
mai un lotto più vecchio. Un mittente può avanzare a lotti successivi lungo la
catena, un header verificato alla volta; conserva il lotto verificato più alto e
rifiuta il rollback.

### 4.3 Bundle, link e transcript v2

Il bundle v2 è diviso in un header firmato immutabile (`bundle_header_v2`) e
voci rotanti autenticate separatamente. L'header contiene i componenti statici
canonici: chiavi di identità pairwise, signed prekey per curva e KEM del profilo,
radice delle prekey monouso per l'accordo iniziale (`opk_root`), profilo/registro
algoritmi, inbox, mappa `pq_prekey_baseline` per ogni KEM reticolare e binding
esplicito `mkid`/chiave per la chiave McEliece di lunga durata. La firma
composita dell'identità copre il CBOR deterministico dell'header (dominio
dedicato v2), è trasportata accanto all'header e non è un campo dell'header
stesso né parte dell'hash di `fp`. Le voci scaricabili delle prekey monouso e
delle prekey del ratchet sono oggetti separati autenticati contro le proprie
radici firmate tramite percorsi Merkle; non sono campi dell'header firmato. I
nomi esatti dei campi saranno finalizzati nella revisione normativa del
protocollo; la semantica richiesta è:

- `link_v2` porta `v = 2`, `profile`, `relay`, `channel` e `fp`, dove
  `fp = H256(CBOR(bundle_header_v2))`.
- `fp` impegna l'header firmato immutabile del bundle, inclusi `opk_root` e
  `pq_prekey_baseline`; non calcola l'hash delle voci scaricabili di prekey.
  `opk_root` appartiene a questa generazione di bundle: ruotare il lotto di
  prekey monouso produce un nuovo `bundle_header_v2` con nuovo `opk_root`, nuovo
  `fp` e nuovo link per le **nuove** sessioni; le sessioni esistenti restano
  legate al proprio header/transcript e non sono modificate. Mantenere lo stesso
  link attraverso una rotazione OPK richiederebbe un oggetto OPK rotante separato
  fuori dall'header immutabile, fuori da questo design.
- `transcript_v2` è
  `H256("lateo/v2/transcript" || CBOR(link_A_v2) || CBOR(bundle_header_A_v2) || CBOR(link_B_v2) || CBOR(bundle_header_B_v2) || ika || ek_A_pub || ct_s || ct_m)`,
  dove A è l'iniziatore, B il responder, `ika` è la chiave DH di identità
  dell'iniziatore e `link_A_v2`/`bundle_header_A_v2` sono resi disponibili al
  responder secondo il §3.2. Il responder DEVE verificare che `ika` sia la chiave
  di identità DH in `bundle_header_A_v2`, altrimenti rifiuta con
  `IdentityBindingError`. Le etichette KDF di root, init, ready, chain,
  DH-ratchet e PQ-ratchet usano il prefisso `lateo/v2/` e la stessa disciplina
  di separazione di dominio di v1. L'encoding esatto del trasporto del
  link/header dell'iniziatore è finalizzato nella revisione normativa (proposta:
  `link_A_v2` nell'header/AAD init e fetch/verifica del bundle dalla directory
  prima di derivare la root).
- Consumare o rimuovere voci di prekey monouso o del ratchet non cambia mai
  `bundle_header_v2` o `transcript_v2`; i test devono fissare questa stabilità.
- L'handshake usa ancora le signed prekey del bundle e le prekey monouso per
  l'accordo iniziale. Le prekey fresche del ratchet prendono il controllo al
  primo confine di epoca dopo che la sessione è diventata attiva. La `spk` del
  bundle per il KEM reticolare non viene riusata per i refresh di epoca
  successivi in v2.

### 4.4 Header dei messaggi e schedulazione delle epoche

Un header di messaggio v2 ha le chiavi obbligatorie `v`, `kind`, `sid`, `n`,
`ep`. Le chiavi opzionali sono `dh`, `ct_s`, `pk_s`, `batch_s`, `ct_m`, `pk_m`.
L'insieme delle chiavi è esatto; chiavi sconosciute vengono rifiutate. Regole di
presenza:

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
| `batch_s` | uint64, presente se e solo se `ct_s` è presente; numero del lotto che contiene `pk_s` |
| `ct_m` | bytes(lunghezza ciphertext Classic McEliece; 194 per ROBUST non-`pc` 6960119), presente sulla schedulazione McEliece |
| `pk_m` | bytes(16), presente se e solo se `ct_m` è presente; uguale al `mkid` fissato |

**Metadati in chiaro e correlazione.** L'header v2 espone più metadati del
formato canonico v1, dove `ratchet_data` viaggia dentro l'AEAD. È il prezzo per
classificare le epoche e risolvere le prekey senza tentativi di decifratura:

| Campo | Relay | Directory | Osservatore | Motivo / effetto |
| --- | --- | --- | --- | --- |
| `v`, `kind`, `sid`, `n` | sì | no | sì | instradamento/contatori; `sid` è per sessione pairwise, non identità globale |
| `ep` | sì | no | sì | classificazione epoca e riordino; rivela il confine e la frequenza delle epoche |
| `dh`, `ct_s`, `ct_m` | sì (valore o lunghezza) | no | sì | chiave DH pubblica e ciphertext; le lunghezze sono già osservabili |
| `batch_s`, `pk_s`, `pk_m` | sì | correlabili con `(channel, kem, batch)` ed entry servite | sì | lookup, binding AAD/KDF e pending; `(batch_s, pk_s)` è correlabile con la directory e rivela quali lotti sono in uso |
| corpo del messaggio | no | no | no | cifrato con AEAD |

Il relay e un osservatore vedono quindi l'epoca e i riferimenti di prekey; la
directory vede channel, richieste di lotti/entry e numeri di lotto. Non esiste
un identificatore globale, ma la correlazione aumenta rispetto al v1 canonico:
è un tradeoff dichiarato nella limitazione sui metadati del §11; una
minimizzazione futura (riferimenti cifrati con fallback) è fuori da questo
design.

**Confini di epoca.** Il mittente mantiene uno stato di epoca:

- L'epoca 0 inizia con la root di sessione derivata dall'handshake. Non porta di
  per sé refresh `ct_s`/`ct_m`.
- Il mittente apre l'epoca `ep + 1` al primo invio dopo che si verifica una
  delle due condizioni:
  1. ha inviato `EPOCH` messaggi nell'epoca corrente, oppure
  2. il suo orologio locale riporta che dall'apertura dell'epoca corrente sono
     trascorsi almeno `T_epoch`.
- Il primo messaggio di ogni nuova epoca `ep >= 1` DEVE portare un riferimento e
  un ciphertext di prekey reticolare fresca (`batch_s`, `pk_s`, `ct_s`). Se
  `ep % M == 0`, porta anche il riferimento e il ciphertext McEliece (`pk_m`,
  `ct_m`).
- I messaggi che non sono di confine non portano `ct_s`, `pk_s`, `batch_s`,
  `ct_m` o `pk_m`.
- Il mittente NON DEVE superare `EPOCH` messaggi in un'epoca. Un'epoca attivata
  dal tempo può essere più corta; un'epoca attivata dal conteggio dei messaggi
  termina prima di superare il conteggio.
- Tutti i messaggi di un'epoca portano lo stesso `ep`. `ep` aumenta esattamente
  di uno a ogni confine; non diminuisce mai e non salta un'epoca. Un messaggio
  senza prekey di confine non può aprire una nuova epoca.
- `n`, `ep` e `batch` sono contatori unsigned a 64 bit e NON DEVONO andare in
  wrap. Se l'invio o la pubblicazione supererebbe `n = 2^64-1` o richiederebbe
  di incrementare `ep = 2^64-1` (o una catena supererebbe `batch = 2^64-1`), il
  mittente si ferma e richiede un nuovo accordo/identità
  (`CounterExhaustedError` / `EpochExhaustedError` proposti); il destinatario
  rifiuta valori in wrap, nulli o diminuiti.

**Cambio di schedulazione proposto.** Questa schedulazione v2 è diversa da
quella del POC v1, dove il refresh PQ è attaccato al messaggio il cui contatore
è un multiplo di `EPOCH`. In v2 il refresh è portato dal primo messaggio della
nuova epoca, dopo il trigger dell'epoca precedente. È un cambiamento deliberato
del wire v2, non una modifica silenziosa di v1; i vettori v1 restano congelati.
Il piano di allineamento del POC (issue #35) deve rendere esplicita la
differenza di schedulazione e la decisione sui parametri.

**Autorità del destinatario e finestra di riordino.** Il destinatario non si
fida del proprio orologio per inferire un confine di epoca. Segue l'`ep`
autenticato negli header, verifica che `ep` sia monotono e consecutivo e
controlla le regole di presenza. La classificazione è:

- `ep < recv_ep`: messaggio di epoca vecchia, ammesso solo se la chiave/skipped
  key esiste ancora; altrimenti rifiuto esplicito (`ExpiredPrekeyError`,
  `UnknownPrekeyError` o replay), senza fallback;
- `ep == recv_ep`: epoca corrente, con le regole esistenti;
- `ep == recv_ep + 1`: epoca successiva; confine o messaggio dietro un input
  mancante può andare in pending secondo le regole esistenti;
- `recv_ep + 1 < ep <= recv_ep + MAX_EPOCH_SKIP` (proposta
  `MAX_EPOCH_SKIP = MAX_PENDING = 64`): messaggio strutturalmente valido di
  epoca futura ammesso al pending limitato, senza decapsulazione né mutamento
  della catena, soggetto a `MAX_PENDING` e alla policy esistente di
  overflow/drop; non è un errore terminale;
- `ep > recv_ep + MAX_EPOCH_SKIP`: rifiuto strutturale senza mutamento di stato
  come `EpochGapError` (proposta di sottoclasse di `ProtocolError`), fuori dalla
  finestra che il pending potrebbe colmare.

**Ordine dei controlli e uscita dallo stallo.** Il controllo del salto di
contatore pre-autenticazione D1 (`n - recv_n - 1 > MAX_SKIP`) resta quello
esistente e viene valutato PRIMA della classificazione per epoca e
dell'ammissione a pending; un confine perso con traffico successivo accumula
quindi gap di contatore e porta alla transizione terminale `DESYNCHRONIZED`
entro `MAX_SKIP` messaggi, con l'evento esplicito esistente. Se il mittente si
ferma prima, i messaggi restano pending con eventi espliciti; non esiste un
timeout di protocollo o un contratto di ritrasmissione: l'uscita è l'arrivo del
confine mancante, `abandon()` o un nuovo accordo. La policy D1/`MAX_SKIP`
conserva il marcatore beta D1/Q5. `MAX_SKIP`, l'API pending e la semantica di
skipped-key restano invariati nella forma; la finestra per epoca e l'ordine D1
sono una modifica v2 esplicita (vedi §3.3). I trigger temporali sono
comportamento del mittente; l'accettazione del destinatario si basa sulla
struttura autenticata, mai sul confronto di orologi.

### 4.5 Mix PQ del ratchet e binding di sessione

Su un messaggio di confine, dopo il mix DH se presente, il mix PQ v2 è:

```text
chain' = HKDF-SHA-512(
    ikm  = chain || ss_s || ss_m,
    salt = transcript_v2,
    info = "lateo/v2/pq-ratchet" || sid || n_be64 || ep_be64
           || batch_s_be64 || pk_s || pk_m || ct_s || ct_m,
    L    = 32
)
```

Le componenti assenti (`batch_s`/`pk_s`/`ct_s` quando non si applica un refresh
reticolare; `ss_m`/`pk_m`/`ct_m` quando la schedulazione McEliece non si
applica) sono stringhe vuote; tutte le componenti presenti hanno dimensioni
fissate dal registro (`batch_s` è big-endian a 8 byte). L'header è il dato
associato AEAD come in v1, ora su CBOR deterministico con campi a byte grezzi.
Le etichette message-key e chain-key usano `lateo/v2/`.

Conseguenze del binding:

- cambiare `link_A_v2`, `bundle_header_A_v2`, `link_B_v2`,
  `bundle_header_B_v2`, `ika`, `ek_A_pub`, `sid`, `n`, `ep`, `batch_s`, `pk_s`,
  `pk_m`, uno dei ciphertext o la prekey scelta cambia l'input KDF o il dato
  associato e invalida l'AEAD;
- il responder rifiuta la sessione se `ika` non è la chiave DH di identità in
  `bundle_header_A_v2` o se l'header/baseline dell'iniziatore manca dal
  `transcript_v2` (`IdentityBindingError`); identità e baseline del peer sono
  quindi autenticati in entrambe le direzioni;
- un lotto di prekey è firmato per un solo `pid` pairwise; usare una chiave di
  un altro peer, profilo, algoritmo o scopo fallisce la verifica;
- un id di prekey è unico solo dentro un lotto: la coppia `(batch_s, pk_s)`
  viene registrata con `(sid, ep)` al primo uso autenticato; un secondo uso in
  un'altra sessione o epoca viene rifiutato come riuso di prekey, e la
  cancellazione monouso della chiave privata garantisce che la coppia non possa
  essere usata di nuovo;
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
- Un lotto contiene esattamente `PREKEY_BATCH_SIZE` voci per ogni KEM
  reticolare. `PREKEY_BATCH_SIZE` è un valore esatto del profilo: la bozza
  canonica propone 100 (valore iniziale di bozza, questione aperta in beta; non
  ratificato); il profilo di test POC `ROBUST-POC-TEST-V2` dichiara
  `PREKEY_BATCH_SIZE = 8`. Il limite di sanità del protocollo è
  `1 <= count <= PREKEY_BATCH_MAX` (proposto 1000), e `count` DEVE essere uguale
  sia al valore del profilo sia al numero di voci/foglie uniche. Generatori, ID
  e casualità usano l'RNG sicuro di produzione; gli hook deterministici sono
  solo per i test al confine del client, come nel POC esistente.
- Il client rifornisce proattivamente quando le voci non usate scendono sotto il
  20% e comunque almeno ogni 30 giorni, e immediatamente quando tutte le voci
  sono state **consumate autenticamente** o un evento di recupero lo richiede. La
  generazione è fuori dal percorso critico dei messaggi ove possibile. Lo
  svuotamento delle copie in directory da parte di un attaccante non equivale al
  consumo autenticato: il client ripubblica le stesse entry firmate ancora non
  consumate (byte identici, azione idempotente) con backoff/rate limit
  `PREKEY_REPUBLISH_MIN_INTERVAL` (proposta 60 secondi, backoff esponenziale) e
  non genera nuove chiavi per una sola negazione di servizio della directory. La
  nuova keygen è riservata ai trigger di policy o al consumo autenticato, così un
  attaccante non amplifica CPU/firma illimitatamente (§7.4).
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
  handshake autenticato (che include il bundle firmato di entrambi i peer, §3.2
  e §4.3), non dalla directory. Verifica la firma composita sull'header del
  lotto con quelle chiavi e controlla `pid`, profilo, algoritmo, KEM, scopo,
  lunghezze di chiave, insieme esatto dei campi, `count` rispetto al profilo e al
  conteggio delle foglie uniche, `not_after >= issued_at` se presente, percorsi
  Merkle e policy temporale del §4.2. La directory conserva gli header dei lotti
  per `PREKEY_BATCH_HEADER_RETENTION` (proposta 30 giorni) e almeno gli ultimi
  `MAX_BATCH_WALK` lotti, indipendentemente dal download delle entry (§4.2).
- La directory rimuove una voce scaricata come richiesto dalla regola canonica
  di anti-riuso delle prekey, ma il protocollo non si affida mai a quella
  rimozione per riservatezza o semantica monouso. Una directory malevola può
  negare servizio o sprecare voci; non può forgiare, sostituire o riportare
  silenziosamente indietro un lotto autenticato.

### 5.3 Scoperta e selezione ("latest key")

- Ogni mittente mantiene, per `(pid, kem)`, una testa di catena verificata
  inizializzata al baseline del **peer** contenuto nel `transcript_v2`: per
  l'iniziatore è il bundle del responder; per il responder è il bundle
  dell'iniziatore verificato nell'handshake (§3.2, §4.3). Può memorizzare in
  cache header verificati in una finestra limitata.
- Indirizzamento: usa il `peer_directory = (relay, channel, pid)` fissato dal
  link del peer nel §3.2 e richiede header/entry con l'endpoint basato sul
  canale, per `(kem, batch)`.
- Per avanzare, il mittente richiede alla directory l'header del lotto successivo
  e lo verifica contro la catena: firma composita dell'header, `pid`, profilo,
  algoritmo, KEM, scopo, `prev_root` e `batch` consecutivi. Non salta mai un
  numero di sequenza non verificato: la catena hash-concatenata rende autentica
  l'assenza di omissioni e impedisce il rollback; un head monotono firmato
  alternativo richiederebbe un nuovo oggetto mutabile e regole proprie, quindi
  non è proposto qui. In un singolo avanzamento verifica al massimo
  `MAX_BATCH_WALK = 8` header consecutivi; se è più indietro, se un header manca
  o la catena è discontinua, fallisce in modo chiuso
  (`PrekeyChainWalkError` proposto) e richiede un nuovo accordo/baseline invece
  di percorrere una catena illimitata o tornare a una vecchia chiave del bundle.
  Ogni header porta la propria firma composita: byte e verifiche sono
  contabilizzati nel §7.4. La directory è attesa conservare gli header per
  `PREKEY_BATCH_HEADER_RETENTION` (30 giorni) e almeno gli ultimi
  `MAX_BATCH_WALK` lotti, ma è non fidata e il limite del client vale comunque.
- A un confine di epoca, il mittente richiede la voce non usata successiva
  (voce più percorso Merkle) dal lotto verificato più alto per il KEM
  reticolare e ne verifica il percorso prima dell'uso. Il riferimento scelto è
  la coppia `(batch, id)`, portata sul wire come `(batch_s, pk_s)`. Marca quella
  coppia come consumata nello stato a livello di client per quel `(pid, kem)`,
  così nessuna sessione la riusa; un elenco della directory o il suo
  comportamento di rimozione non è mai autorevole per il monouso. La policy
  temporale locale può rifiutare un lotto candidato prima della selezione (§4.2)
  senza alterare la testa della catena.
- Lo stato delle prekey lato mittente è limitato ai lotti verificati attivi e
  ai riepiloghi dei lotti consumati/chiusi; non cresce con la durata della
  sessione. Se lo stato del mittente va perso, il client fallisce in modo chiuso
  e richiede un nuovo accordo o una sessione fresca invece di riusare
  identificatori. Se il destinatario ha sostituito più di un lotto e ha
  cancellato le chiavi non fissate da pending, un mittente in ritardo riceve un
  rifiuto esplicito e deve usare un nuovo accordo; nessun fallback silenzioso.

### 5.4 Consumo e attivazione

**Mittente.**

1. A un confine, seleziona una voce di prekey fresca verificata e incapsula
   verso di essa.
2. Costruisce l'header di confine con `ep`, `batch_s`, `pk_s`, `ct_s` (e
   `pk_m`/`ct_m` se schedulato).
3. Marca il riferimento `(batch, id)` come consumato/prenotato nello stato del
   client prima della trasmissione in rete. Non torna mai nel pool delle voci
   non usate.
4. Esegue il commit del nuovo stato di epoca al completamento positivo
   dell'invio. Se l'esito dell'invio è ambiguo (per esempio un errore di
   trasporto dopo un possibile post sul relay), il mittente NON DEVE
   ritrasmettere lo stesso confine con la stessa prekey o lo stesso contatore.
   La sessione entra nello stato esplicito non terminale `SEND_UNCERTAIN`
   (flag `send_uncertain`) con la transizione d'uscita in staging
   `outbound_staging` conservata ma non committata. `outbound_staging` contiene
   solo il delta d'uscita: `send_chain`, `send_n`, `send_ep`, `own_dh_sk` se
   l'invio includeva un passo DH, l'esito atteso dei flag DH
   (`need_dh_send`/`expect_dh_recv`) e il riferimento di prekey consumato
   `(batch, id)`. In quello stato `send()` solleva `SendUncertainError` (proposta
   di sottoclasse di `ProtocolError`); `receive_blob()`/`poll()` restano
   consentiti ma operano solo sullo stato di ricezione e su un flag separato
   `recv_dh_reply_due` (più `recv_dh_since_send`), senza leggere o modificare
   `outbound_staging`; un messaggio ricevuto può quindi avanzare il ratchet DH o
   portare un proprio confine senza corrompere lo staging d'invio. `abandon()`
   resta disponibile e idempotente. La risoluzione richiede evidenza applicativa
   esplicita: `resolve_send_confirmed()` committa il delta d'uscita di
   `outbound_staging` (`send_chain`, `send_n`, `send_ep`, `own_dh_sk`,
   riferimento consumato) e poi ricompone i flag DH con lo stato di ricezione:
   `need_dh_send` è vero se un messaggio ricevuto durante l'incertezza richiede
   una risposta DH (`recv_dh_reply_due`), altrimenti resta il valore dello
   staging; `expect_dh_recv` dello staging resta valido solo se non è stato
   ricevuto un passo DH nel frattempo. `resolve_send_not_sent()` scarta
   `outbound_staging` mantenendo `(batch, id)` bruciato e lo stato di
   ricezione/flags già committato dai messaggi interposti, così il prossimo invio
   seleziona una nuova prekey e risponde al DH ricevuto. In entrambi i casi le
   modifiche di ricezione già committate non vengono annullate. Senza evidenza
   l'unica risoluzione è l'abbandono e un nuovo accordo. Non viene introdotto
   alcun contratto automatico di ritrasmissione (Q1 resta rinviato). I nomi
   esatti dei campi e dei flag sono finalizzati nella revisione normativa; la
   matrice POC copre la ricezione interposta con avanzamento DH e con messaggio
   di confine prima di entrambe le risoluzioni.

**Destinatario.**

1. Valida strutturalmente l'header e classifica l'epoca rispetto allo stato
   della sessione. Lo store di prekey del destinatario appartiene alla propria
   identità pairwise; cerca la prekey privata indicizzata da
   `(kem, batch_s, pk_s)` dell'header autenticato, senza consumarla. Non indicizza
   mai per il `pid` del peer.
2. Decapsula e deriva in staging, esattamente come richiede la regola esistente
   di autenticazione prima del commit.
3. Solo dopo il successo dell'AEAD del messaggio, esegue il commit
   dell'avanzamento di epoca, lega `(sid, ep)` a `(batch_s, pk_s)` (e `pk_m` se
   presente), marca il riferimento consumato, cancella il riferimento alla
   chiave privata e esegue il drain esistente. In caso di qualsiasi fallimento,
   la chiave privata resta conservata e tutto lo stato della sessione resta
   invariato (a parte le esistenti admission di pending limitate e i relativi
   eventi, ove applicabili).

**Attivazione.** L'attivazione del mittente avviene quando trasmette il confine
che apre l'epoca; l'attivazione del destinatario avviene solo al commit
autenticato. Il destinatario non attiva mai un'epoca da un header non
autenticato, e un messaggio forgiato non può distruggere una prekey o far
avanzare l'epoca.

### 5.5 Ritiro e conservazione delle chiavi private

Lo store privato di prekey del destinatario usa una sola macchina a stati di
conservazione per `(own pid, kem)`. Le chiavi sono indicizzate da
`(kem, batch, id)`; il `pid` del peer non fa parte dell'indice dello store. Un
riferimento di prekey `(batch, id)` viene conservato secondo esattamente uno di
questi stati:

- **Pubblicate (lotto corrente e precedente):** sono conservati al massimo due
  lotti pubblicati per `(own pid, kem)` (`PREKEY_RETENTION_BATCHES = 2`). Tutte
  le chiavi private non usate del lotto corrente e di quello immediatamente
  precedente restano disponibili.
- **Chiavi di lotti ritirati fissate da pending:** quando un nuovo lotto
  sostituisce il precedente, il lotto pubblicato più vecchio va in ritiro
  immediato. Le sue chiavi private non usate vengono cancellate tranne quelle
  referenziate da un envelope pending (incluso un messaggio di confine pending);
  quelle chiavi restano fissate finché ogni envelope pending che le referenzia
  viene elaborato, scartato (overflow, fallimento di drain, scadenza, rifiuto
  strutturale o abbandono) o la sessione termina. Al massimo `MAX_PENDING` chiavi
  di lotti ritirati possono essere fissate insieme, perché ogni envelope pending
  referenzia al più una coppia `(batch, id)`. Lo scarto di una voce pending
  rilascia immediatamente il riferimento e cancella la chiave ritirata se nessun
  altro pending la referenzia.
- **Consumate:** dopo che il messaggio di confine è autenticato ed è stato
  eseguito il commit, la sua chiave privata viene cancellata immediatamente. I
  messaggi successivi della stessa epoca non ne hanno bisogno: il loro stato di
  catena incorpora già il segreto decapsulato. Se il messaggio di confine è
  pending perché manca un input DH/PQ precedente, la sua chiave privata è
  fissata da pending finché il confine viene elaborato o la voce pending viene
  scartata come sopra.
- **Nessuna scadenza a orologio (`PREKEY_GRACE` ritirato):** il destinatario non
  cancella chiavi private in base al proprio orologio. Entro il limite di due
  lotti pubblicati, le voci non usate del lotto precedente restano disponibili
  finché l'avanzamento dei lotti le sostituisce (con un secondo nuovo lotto) o
  finché un pending le rilascia; un confine spedito prima e consegnato in ritardo
  non viene rifiutato per un timestamp o per un timer locale. Se un deployment
  vuole reclamare memoria prima, deve usare `abandon()`/nuovo accordo esplicito,
  non una cancellazione silenziosa. Avanzamento dei lotti e riferimenti pending
  fanno fede; l'orologio non è un input di conservazione.
- **Limite rigido e scadenza:** lo store privato totale per `(own pid, kem)` è
  limitato a `2 * PREKEY_BATCH_SIZE + MAX_PENDING` chiavi (pubblicate più quelle
  fissate da pending). Dopo il ritiro di un lotto o di una chiave non più fissata
  da pending, un messaggio tardivo che li referenzia viene rifiutato con
  `ExpiredPrekeyError` / `UnknownPrekeyError`; il destinatario non torna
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
| Firma del lotto, `pid`, profilo, alg, KEM, scopo, percorso, lunghezza, `count`, `not_after >= issued_at` o insieme di campi non validi | Rifiuto prima dell'uso (`PrekeyAuthenticationError` / `ProfileError` / `ProtocolError`); nessuna modifica allo stato della sessione. |
| Id di voce duplicato nel lotto, `count` incoerente, lotto in conflitto o percorso Merkle malformato | Rifiuto; il contenuto della directory non muta mai lo stato della sessione. |
| Stesso id di prekey in due lotti diversi | Consentito come riferimenti distinti `(batch, id)`; il `batch_s` autenticato seleziona la chiave privata. `batch_s` mancante/incoerente, lookup sul lotto sbagliato o chiave pending ambigua vengono rifiutati; lookup e pending sono indicizzati da `(kem, batch_s, pk_s)`. |
| Riferimento di prekey riusato in un'altra sessione/epoca | Rifiuto dopo il primo uso autenticato (chiave privata cancellata/binding monouso; `PrekeyReuseError` o `UnknownPrekeyError`); nessun avanzamento di catena. |
| Salto di epoca maggiore di uno ma entro `MAX_EPOCH_SKIP` (`recv_ep + 1 < ep <= recv_ep + MAX_EPOCH_SKIP`) | Messaggio strutturalmente valido ammesso al pending limitato (nessuna decapsulazione, nessun avanzamento della catena), soggetto a `MAX_PENDING` e alla policy esistente di overflow/drop con evento esplicito. Il controllo D1/`MAX_SKIP` sul gap di contatore è valutato prima e può portare a `DESYNCHRONIZED` dopo `MAX_SKIP` messaggi. |
| Salto di epoca oltre la finestra (`ep > recv_ep + MAX_EPOCH_SKIP`) | Rifiuto strutturale senza mutamento di stato (`EpochGapError`, proposta di sottoclasse di `ProtocolError`); fuori dalla finestra colmabile dal pending. La policy D1/`MAX_SKIP` resta invariata e eredita il marcatore beta D1/Q5. |
| Replay o duplicato di un messaggio con stesso contatore/digest | Restano autorevoli i rifiuti esistenti di replay/contatore/skipped-key monouso; un tentativo forgiato fallito non distrugge lo stato KEM. |
| Messaggio di confine forgiato con riferimento di prekey plausibile | La decapsulazione/staging può spendere lavoro limitato, ma il fallimento AEAD scarta lo staging e non consuma la chiave privata né fa avanzare l'epoca. |
| Perdita del messaggio di confine con ciphertext di prekey | I messaggi successivi di quell'epoca restano pending finché il confine arriva; se perso definitivamente, con traffico continuo il gap di contatore cresce e porta a `DESYNCHRONIZED` entro `MAX_SKIP` messaggi (evento esplicito), oppure il pending va in overflow con eventi espliciti; se il mittente si ferma, la sessione resta in stallo con pending e richiede `abandon()`/nuovo accordo. Q1 rinviato; nessun contratto di ritrasmissione. |
| Esaurimento del lotto verificato del mittente | Il mittente si ferma prima di aprire una nuova epoca (`PrekeyExhaustedError`), può terminare i messaggi già nell'epoca corrente e riprova la scoperta. Il destinatario rifornisce un nuovo lotto firmato solo dopo consumo autenticato o policy, non per un semplice svuotamento della directory. Nessun fallback a chiave statica. |
| Un attaccante esaurisce le voci della directory | Solo disponibilità/DoS; il destinatario ripubblica le stesse entry firmate non consumate con backoff/rate limit (`PREKEY_REPUBLISH_MIN_INTERVAL`, proposta 60 secondi) e non genera nuove chiavi per un semplice drain; nessuna rottura di riservatezza o autenticità. L'anti-spam resta una questione canonica aperta. |
| Catena più lunga di `MAX_BATCH_WALK`, header mancante o catena discontinua | Il mittente fallisce in modo chiuso (`PrekeyChainWalkError` proposto) e richiede un nuovo accordo/baseline; non percorre catene illimitate e non salta header non verificati. |
| Il destinatario perde lo stato delle prekey o si riavvia senza storage | La prekey sconosciuta/scaduta rifiuta il confine; nessun fallback; serve un nuovo accordo. La persistenza di produzione è un requisito di deployment, fuori dall'ambito POC. |
| Il messaggio di confine arriva fuori ordine prima di contatori precedenti | La classificazione pending esistente lo conserva solo se strutturalmente valido; la chiave privata resta conservata; il drain autenticato attiva l'epoca al proprio turno. |
| Messaggio tardivo di un'epoca/chiave ritirata | Rifiuto esplicito (`ExpiredPrekeyError` / `UnknownPrekeyError`); nessun re-keying silenzioso. |
| Terzo lotto o chiave ritirata con riferimenti pending | Sono mantenuti solo lotto corrente + precedente; le chiavi di lotti ritirati sopravvivono solo se fissate da pending, entro `MAX_PENDING`, e vengono rilasciate subito quando le voci pending vengono scartate. Il limite locale opzionale non trattiene un terzo lotto pubblicato. |
| Policy temporale: `not_after`/`issued_at` scaduti o futuri, skew, regressione dell'orologio | La policy locale del mittente può rifiutare la selezione con `PrekeyExpiredError` / `PrekeyNotYetValidError` / `ClockRegressionError`; il destinatario non rifiuta messaggi validi e autenticati né cancella chiavi necessarie a pending o un lotto precedente per il proprio orologio; `PREKEY_GRACE` è ritirato e l'ordine della catena governa la freschezza. |
| Esito dell'invio ambiguo | La sessione entra nello stato esplicito non terminale `SEND_UNCERTAIN`; `send()` solleva `SendUncertainError`; il delta d'uscita è in `outbound_staging` non committato; `receive_blob()`/`poll()` restano disponibili e operano solo sullo stato di ricezione/flags (anche con passo DH o confine), senza modificare lo staging; `resolve_send_confirmed()` committa lo staging e ricompone i flag DH con il ricevuto, `resolve_send_not_sent()` scarta lo staging mantenendo il riferimento bruciato e lo stato di ricezione; `abandon()` resta disponibile; il riferimento di prekey non viene mai riusato. |
| Recupero dopo uno stallo | Il destinatario pubblica un lotto successivo valido; il mittente lo verifica dalla propria testa e riprende al prossimo confine di epoca nella stessa sessione; se stato o conservazione sono persi, serve un nuovo accordo. |

Famiglie di errori proposte (nomi esatti da finalizzare nell'issue di
implementazione): `PrekeyError(ProtocolError)` con varianti di autenticazione,
rollback, riuso, sconosciuta, scaduta, non-ancora-valida ed esaurimento;
`EpochError` con `EpochGapError`/`EpochExhaustedError`; `CounterExhaustedError`;
`SendUncertainError`; `ClockRegressionError`/`TimePolicyError`;
`IdentityBindingError`; `PrekeyChainWalkError`; errori di rifiuto di versione. Le semantiche esistenti di replay, autenticazione, overflow
pending e desincronizzazione restano invariate dove si applicano ancora.

## 7. Limiti di risorse e costi KEM

### 7.1 Parametri e default proposti

| Parametro | Valore proposto / regola | Nota |
| --- | --- | --- |
| `EPOCH` | Intero fissato dal profilo `>= 1`; bozza canonica 50 messaggi vs POC 3 | Non cambiato qui; approvazione esplicita richiesta per cambiare il POC. |
| `T_epoch` | Secondi interi fissati dal profilo `>= 1`; bozza canonica 7 giorni; il POC non ha orologio fidato | Trigger locale del mittente; orologio iniettabile solo nei test. |
| `M` | Intero fissato dal profilo `>= 1`; bozza canonica 7 vs POC 2 | Cadenza del refresh McEliece. |
| `PREKEY_BATCH_SIZE` | **Esatto** per profilo: `ROBUST-CANONICAL-V2 = 100` (bozza canonica, valore iniziale di bozza da validare in beta); `ROBUST-POC-TEST-V2 = 8` | `count` DEVE essere uguale a questo valore di profilo e al conteggio delle foglie uniche. |
| `PREKEY_BATCH_MAX` | 1000 voci (limite di sanità del protocollo) | `1 <= count <= PREKEY_BATCH_MAX`; la dimensione esatta resta fissata dal profilo. |
| `PREKEY_REPLENISH_BELOW` | 20% non usato | Valore iniziale della bozza canonica §6 (questione aperta in beta; non ratificato). |
| `PREKEY_BATCH_MAX_AGE` | 30 giorni | Cadenza iniziale di rotazione della bozza canonica §6 (questione aperta in beta; non ratificata). |
| `PREKEY_RETENTION_BATCHES` | 2 lotti pubblicati (corrente + precedente) per `(own pid, kem)`; più al massimo `MAX_PENDING` chiavi di lotti ritirati fissate da pending | Limite unificato in §5.5 e §7.3; nessuna cancellazione a orologio. |
| `MAX_EPOCH_SKIP` | Proposto `= MAX_PENDING = 64` | Finestra massima di epoche future ammesse in pending; oltre si rifiuta con `EpochGapError`. |
| `MAX_BATCH_WALK` | Proposto 8 header consecutivi per avanzamento | Oltre: fallimento chiuso (`PrekeyChainWalkError`) e nuovo accordo/baseline. |
| `PREKEY_BATCH_HEADER_RETENTION` | Aspettativa di servizio: 30 giorni e almeno gli ultimi `MAX_BATCH_WALK` lotti | Non fidata; il client applica comunque `MAX_BATCH_WALK`. |
| `PREKEY_REPUBLISH_MIN_INTERVAL` | Proposto 60 secondi, backoff esponenziale | Rate limit per ripubblicare le stesse entry firmate non consumate dopo drain della directory; non forza nuova keygen. |
| `CLOCK_SKEW_TOLERANCE` | Default proposto 300 secondi, policy locale | Usato solo per la selezione temporale del mittente (§4.2); mai per l'accettazione dei messaggi o la conservazione delle chiavi del destinatario. |
| `MAX_SKIP`, `MAX_PENDING`, `MAX_REPLAY`, `MAX_EVENTS` | Invariati: 1000 per generazione/due generazioni, 64, 128, 256 | Limiti esistenti della macchina a stati; `MAX_EPOCH_SKIP` è proposto pari a `MAX_PENDING`. |

`PREKEY_GRACE` è ritirato: non esiste una scadenza a orologio per la
conservazione delle chiavi private del destinatario.

**Domini di contatori e parametri.** `EPOCH`, `M` e `T_epoch` sono interi
positivi fissati dal profilo; valori zero, negativi, non interi o non previsti
dal profilo sono errori di configurazione e vengono rifiutati nei test. I
contatori `n`, `ep` e `batch` sono unsigned a 64 bit e non vanno mai in wrap:
quando un invio supererebbe `n = 2^64-1`, richiederebbe di incrementare
`ep = 2^64-1` o una catena supererebbe `batch = 2^64-1`, il mittente si ferma e
richiede un nuovo accordo/identità; il destinatario rifiuta valori in wrap,
nulli o diminuiti. Resta in vigore la validazione esistente di `n`.

### 7.2 Dimensioni per il profilo ROBUST

| Componente | Chiave pubblica | Chiave segreta | Ciphertext | Segreto condiviso |
| --- | ---: | ---: | ---: | ---: |
| sntrup761 | 1.158 B | 1.763 B | 1.039 B | 32 B |
| Classic McEliece 6960119 non-`pc` | 1.047.319 B | 13.948 B | 194 B | 32 B |

Le varianti McEliece `pc` non sono usate: ROBUST 6960119 `pc` ha ciphertext da
226 byte; PARANOID 8192128 non-`pc` da 208 byte / `pc` da 240 byte; COMPLIANT
non usa Classic McEliece e usa ML-KEM-1024 (più l'eventuale HQC-192). Gli altri
profili usano le dimensioni fissate dal registro e seguono le stesse formule.

### 7.3 Contabilità di memoria

- **Store privato di prekey del destinatario:** al massimo due lotti pubblicati
  (corrente + precedente) più al massimo `MAX_PENDING` chiavi di lotti ritirati
  fissate da pending per `(own pid, kem)`, con limite:
  `(2 * PREKEY_BATCH_SIZE + MAX_PENDING) * secret_key_bytes + metadata`.
  Per sntrup761 con `PREKEY_BATCH_SIZE = 100`, `MAX_PENDING = 64`:
  `(2 * 100 + 64) * 1.763 = 465.432` byte (circa 454,5 KiB) di materiale di
  chiave privata per KEM reticolare per identità pairwise, escluso l'overhead
  fisso degli oggetti Python. Di questi, `2 * 100 * 1.763 = 352.600` byte
  coprono i due lotti pubblicati e fino a `64 * 1.763 = 112.832` byte coprono i
  lotti ritirati fissati da pending. ML-KEM-1024 usa la dimensione di chiave
  segreta fissata dal registro; McEliece `pc` non fa parte dei lotti. Gli
  envelope pending restano limitati separatamente; nessuno store di prekey
  cresce con il volume di traffico della sessione. Poiché le identità sono
  pairwise, la memoria totale del client è lineare rispetto ai contatti attivi:
  ogni identità pairwise attiva richiede il proprio store limitato; non esiste
  un pool globale condiviso. Non esiste un tetto globale nel protocollo: con
  1.000 identità pairwise ROBUST il solo store privato può raggiungere circa
  444 MiB (`465.432 B × 1.000`), più il materiale pubblico dei lotti (circa
  110 MiB per 1.000 contatti); per `ROBUST-POC-TEST-V2` con `B = 8` il limite
  privato per contatto è `(2 * 8 + 64) * 1.763 = 141.040` byte. Un tetto globale
  e una politica di eviction appartengono allo storage di produzione e sono fuori
  ambito (§10 #10); i deployment devono limitare i contatti attivi o applicare
  quote. Il materiale pubblico dei lotti aggiunge circa `100 * 1.158 = 115.800`
  byte di chiavi pubbliche sntrup761 più identificatori/percorsi per lotto
  conservato per contatto.
- **Stato del mittente:** al massimo la finestra di catena verificata più i
  riepiloghi di consumo del lotto corrente/precedente indicizzati da
  `(batch, id)`; nessun insieme illimitato di tutti gli id storici di prekey. I
  lotti chiusi sono riepilogati e non possono essere selezionati di nuovo.
- **Metadati di sessione:** `send_ep`, `recv_ep`, timestamp/conteggi, binding
  epoca-prekey, stato di risoluzione `send_uncertain` e stato dei timer sono a
  dimensione fissa per sessione; lo stato esistente di epoca/catena resta
  limitato dalle regole esistenti di skipped-key/pending.
- **Envelope pending:** i campi header v2 a byte grezzi aggiungono al massimo 48
  byte di materiale logico (`ep` 8 byte, `batch_s` 8, `pk_s` 16, `pk_m` 16) più
  un piccolo overhead CBOR. I limiti esistenti di 72 KiB per voce e 4,5 MiB per
  store pieno dovrebbero restare validi; il test di implementazione deve
  ricalcolare e fissare la contabilità esatta con i campi v2. Non viene
  introdotto nessun nuovo campo a dimensione variabile controllato
  dall'attaccante.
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

Con `EPOCH = 50`, `M = 7` della bozza canonica, l'overhead medio sul wire è
circa `1.039 / 50 ≈ 20,8` byte per messaggio per il ciphertext reticolare più
`194 / (50 * 7) ≈ 0,55` byte per messaggio per McEliece, prima dei piccoli campi
di epoca e identificatori. Con `EPOCH = 3`, `M = 2` del POC l'overhead è più alto
ed è esplicitamente un profilo di test. Un trigger temporale può accorciare le
epoche fino a un confine per messaggio: nel caso peggiore ogni messaggio porta
un `ct_s` (1.039 B) e, con `M = 1`, anche `ct_m` (194 B), quindi circa 1.233 B di
ciphertext per messaggio più i campi header.

**Costo della catena, walk e ripubblicazione.** La firma composita dell'header
di lotto in ROBUST è Ed25519 (64 B) + SLH-DSA-SHA2-192s (16.224 B) = 16.288 B,
oltre al payload dell'header; per PARANOID la firma SLH-DSA-256s è più grande.
Con `MAX_BATCH_WALK = 8`, un avanzamento verifica al massimo 8 header
consecutivi: fino a circa `8 × (payload + 16.288)` byte scaricati e 8 verifiche
composite (8 Ed25519 + 8 SLH-DSA-192s) per avanzamento; la CPU dipende
dall'implementazione e va misurata nel benchmark della PR di implementazione.
Oltre la finestra o con header mancante il mittente fallisce in modo chiuso
(`PrekeyChainWalkError`) e richiede un nuovo accordo. La ripubblicazione delle
stesse entry firmate dopo un drain della directory riusa byte identici, con rate
limit/backoff `PREKEY_REPUBLISH_MIN_INTERVAL` (proposta 60 s) e senza nuova
keygen/firma; l'esaurimento autenticato del lotto è l'unico trigger di nuova
keygen immediata.

**Decapsulazioni KEM per poll e per drain.** Il numero di confini per finestra
non è più derivabile dalla sola schedulazione a contatore: con epoche accelerate
dal tempo o con `M = 1`, ogni header v2 può portare al più un ciphertext
reticolare e uno McEliece. Una derivazione diretta esegue quindi al massimo 2
decapsulazioni (una sntrup/ML-KEM e una McEliece); ogni tentativo di drain di una
voce pending ne esegue al massimo 2. Con `B` blob in un `poll()` e
`MAX_PENDING = 64`, il limite aggregato resta
`2*B + 2*(B + MAX_PENDING) = 4*B + 128` decapsulazioni, ma la giustificazione non
dipende più da `EPOCH`/`M`; un singolo commit con drain pieno può arrivare a
`MAX_PENDING = 64` decapsulazioni reticolari e `MAX_PENDING = 64` decapsulazioni
McEliece nel caso peggiore (i vecchi limiti `22+1`/`11+1` del POC v1 non valgono
in v2 quando ogni pending è un confine). Un confine forgiato con riferimento
plausibile esegue al massimo 2 decapsulazioni prima di fallire AEAD, senza
consumare la chiave privata. La ricerca e la conservazione della chiave privata
non aggiungono operazioni KEM. Test di accounting devono coprire epoche
ravvicinate e drain pieno di confini.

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

- Il transcript v2 ha una propria etichetta di dominio e usa gli oggetti
  immutabili `bundle_header_v2` di entrambi i peer (con `pq_prekey_baseline` e
  `mkid`); include `link_A_v2`, `bundle_header_A_v2`, `link_B_v2`,
  `bundle_header_B_v2`, `ika`, chiave effimera e ciphertext come specificato nel
  §4.3. Il responder deve verificare che `ika` sia la chiave di identità DH del
  bundle firmato dell'iniziatore. Le voci rotanti di prekey sono oggetti separati
  e non alterano mai il transcript. La formula del transcript v1 è intatta.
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
- I nuovi vettori v2 sono previsti come manifest separati, provvisoriamente
  `prekey-batch-v1.json` (catena di lotti/Merkle/firma), `handshake-v2.json`
  (transcript v2 e binding del baseline) e `ratchet-v3.json` (epoche v2, prekey
  fresche, conservazione, casi di fallimento). I nomi dei file sono revisioni
  del manifest per componente, non versioni del protocollo: ogni manifest DEVE
  dichiarare esplicitamente `protocol_version: 2`, la `version` dello schema del
  manifest, profilo, profilo di parametri nominato e avviso di
  provenienza/materiale segreto. Nomi finali/schema sono per la revisione della
  PR di implementazione; registry e README devono documentare la mappatura
  delle versioni di ogni manifest.
- L'equazione di inventario del registry viene aggiornata solo nella PR di
  implementazione; i manifest attivi esistenti restano intatti fino a una
  disposizione revisionata esplicitamente (mantenere come consumer di
  compatibilità v1 o archiviare con un successore).
- **Invariante del registry per versione di protocollo.** Gli attuali test del
  POC `test_exactly_one_active_ratchet_manifest` e la mappa singola
  `VECTOR_FILES` vanno aggiornati esplicitamente e revisionati nella PR di
  implementazione in un'invariante per versione: esattamente un manifest ratchet
  attivo per `protocol_version` (v1: `ratchet-v2.json`; v2: `ratchet-v3.json`),
  entry del registry etichettate con `protocol_version`, mappa dei consumer
  versionata. Non è un indebolimento dei test v1: le asserzioni esistenti v1
  restano valide per la selezione v1 e i consumer v2 hanno la propria selezione;
  ogni manifest nuovo dichiara `protocol_version`. La modifica di test deve
  essere elencata nel corpo della PR di implementazione e nella matrice POC.
- Gli hook deterministici di test coprono nuova generazione di prekey, ID,
  metadati di lotto, trigger di orologio, nonce e materiale KEM registrato.
  Restano solo per i test, richiesti al confine del client ove necessario, e non
  applicano mai monkeypatch a RNG di processo né alterano librerie native. I
  round-trip KEM freschi e i vettori registrati seguono la separazione
  esistente.

## 9. Piano di migrazione

| Fase | Repository | Lavoro | Gate |
| --- | --- | --- | --- |
| 0. Design review | `lateo-im/lateo` issue #3 | Questa proposta bilingue, incluse le chiarificazioni di review; revisione esplicita delle decisioni del §10 | Approvazione esplicita utente/revisori; nessuna implementazione |
| 1. Aggiornamento specifica canonica | `lateo-im/lateo` | Dopo l'approvazione: aggiornare `protocollo.md` / `protocol.en.md`, rationale, threat model e piano dei vettori per il protocollo v2; applicare le correzioni elencate nel §3.4 (dimensioni McEliece/PARANOID/COMPLIANT, sntrup, valori di bozza aperti); recepire la rivalutazione PCS e dell'assunzione 1 del §3.1/§11 | Design approvato; issue atomica collegata |
| 2. Piano di allineamento POC | `lateo-im/lateo-poc` issue #35 | Mappare oggetti/stato v2 sui moduli POC, coesistenza v1/v2, piano nuovi manifest, matrice test, decisioni parametri e variante | PR documentale; CI clean-checkout sulla PR docs; nessun codice |
| 3. Implementazione POC | `lateo-im/lateo-poc` issue #36 | Implementare percorsi v2, pubblicazione/scoperta prekey, stato epoca, conservazione/fallimenti, hook deterministici, nuovi manifest, test aggiornati | Approvazione esplicita di design e parametri; PR atomiche; CI clean-checkout; nessuna modifica a v1/vettori |
| 4. Migrazione default/contatti | Entrambi | Decidere quando nuove identità/sessioni usano v2 di default; le sessioni v1 terminano con v1; emettere nuovi link v2 | Approvazione separata; nessuna migrazione silenziosa |
| 5. Release / pubblicazione vettori | Entrambi | Nuovi manifest e note di rilascio solo dopo implementazione e CI; i manifest archiviati restano congelati | Autorizzazione release separata; nessuna milestone/tag ora |

La matrice dei test dettagliata è mantenuta nel piano di allineamento POC
(`lateo-im/lateo-poc` `docs/fresh-pq-prekeys-alignment.md`, issue #35) per
rinvio ed è parte del materiale di accettazione di questo design; deve essere
aggiornata con le chiarificazioni di review di questa proposta.

Punti di contatto POC previsti per la futura issue di implementazione (non
modificati ora): `client.py` (stato epoca di sessione, lookup prekey,
validazione header, KDF/AD, staging/commit, conservazione, tassonomia errori),
`crypto_core.py` (etichette di dominio v2 e helper di firma/Merkle senza
cambiare primitive), `relay.py` (endpoint directory per lotti/entry di prekey
firmate), utility di serializzazione, hook/fixture deterministici, nuovi consumer
di vettori e voci di registry, e aggiornamenti a documentazione/roadmap.

## 10. Decisioni aperte per revisione esplicita

Il design è completo come proposta, ma l'implementazione non deve iniziare
finché ciascuna decisione seguente non è approvata o modificata esplicitamente.
**Forma dell'approvazione:** l'approvazione esplicita è un commento su
`lateo-im/lateo#3` dell'utente (o di un revisore designato dall'utente) che
indica, per ciascuna voce 1–10 e per le sotto-decisioni elencate, `Approved`,
`Rejected` o `Amended` con la motivazione; il silenzio, un commento parziale o
l'approvazione di una PR non sono approvazione del design. Le decisioni possono
essere approvate separatamente; ogni `Rejected`/`Amended` che richieda un
redesign tiene il design non approvato e `lateo-poc#36` bloccato. Criterio
oggettivo di completamento: tutte le voci sono state dispositionate
esplicitamente, non restano finding Blocker/Major aperti e il design rivisto è
stato verificato nei documenti e nella CI documentale POC.

1. **Protocollo v2 e separazione di dominio.** Approvare `v = 2`, etichette
   `lateo/v2/`, oggetti CBOR v2 a byte grezzi e compatibilità v1 congelata. Se
   rifiutato, il design di prekey fresche richiederebbe una strategia di
   versionamento diversa o un redesign compatibile v1; non raccomandato.
2. **Riapertura ristretta di Q2 (sotto-decisioni separabili).**
   - **2a `ep`:** approvare `ep` su ogni messaggio v2 in header, AAD e KDF.
   - **2b riferimenti prekey:** approvare `batch_s`, `pk_s`, `pk_m` dove
     presenti, con `batch_s` necessario per id unici per lotto e catena (§3.3);
     approvare `MAX_EPOCH_SKIP = MAX_PENDING = 64` e la semantica di
     pending/uscita dallo stallo del §4.4.
   - **2c Q1:** confermare Q1 rinviato senza contratto di ritrasmissione.
   - **Fallback se 2a è rifiutata:** epoca derivata dal solo contatore dei
     messaggi, nessun trigger temporale, nessun `EpochGapError` per epoche
     future, finestra di riordino/pending esistente (`MAX_SKIP`/`MAX_PENDING`);
     impatto: minore tolleranza alle epoche ravvicinate, niente `T_epoch`, costi
     KEM per drain tornano alla formula a contatore v1. Se sono rifiutate anche
     2b/2c, le prekey fresche non possono procedere sul wire v1 e serve un
     redesign separato.
3. **Policy McEliece.** Confermare chiave McEliece di bundle firmata di lunga
   durata fissata tramite `mkid`, nessuna prekey McEliece per epoca, la
   limitazione di forward secrecy e la finestra PCS ritardata del §3.1 e §11. Un
   eventuale design alternativo con prekey McEliece fresche non è richiesto da
   questa proposta: può essere richiesto esplicitamente da utente/revisori come
   workstream separato e richiederebbe un design canonico, un'analisi dei costi
   (≈1 MB di chiave pubblica per epoca per direzione/contatto, ≈20.946 B di
   chiave pubblica per messaggio a `EPOCH = 50`, keygen McEliece) e una nuova
   versione protocollo. Se questa decisione è rifiutata, serve quel design
   separato prima di implementare prekey McEliece fresche.
4. **Variante/dimensione McEliece.** Confermare il mantenimento di non-`pc`:
   ROBUST 6960119 con ciphertext da 194 B (`pc` 226), PARANOID 8192128 da 208 B
   (`pc` 240), COMPLIANT senza McEliece; correggere la prosa canonica e il
   rationale come elencato nel §3.4 (incluse le dimensioni sntrup e lo stato di
   bozza aperta dei default 100/20%/30 giorni). Nessun cambio implicito di
   variante. Se rifiutata, un cambio di variante/profilo richiede nuova voce di
   registro, nuova versione protocollo e nuovi vettori.
5. **Profili di parametri.** Confermare che questo design non cambia né
   `EPOCH = 3`, `M = 2` del POC né 50 messaggi/7 giorni, `M = 7` della bozza
   senza approvazione esplicita e decisione di versione protocollo. Approvare i
   nomi e i valori esatti del §3.5: `ROBUST-CANONICAL-V2` (`EPOCH = 50`,
   `T_epoch = 604800 s`, `M = 7`, `PREKEY_BATCH_SIZE = 100`),
   `ROBUST-POC-TEST-V2` (`EPOCH = 3`, `M = 2`, nessun trigger temporale,
   `PREKEY_BATCH_SIZE = 8`), `PREKEY_BATCH_MAX = 1000`, e la regola di
   dichiarazione nei manifest (`protocol_version: 2`, `version` dello schema,
   profilo nominato con valori esatti, valori stabili nella generazione di
   manifest). Se rifiutata, profili nominati e metadati di vettori/manifest vanno
   riprogettati prima dell'implementazione.
6. **Rotazione del bundle e binding del peer.** Confermare che le sessioni
   esistenti non seguono mai un bundle di identità ruotato, che "latest key"
   significa la catena verificata di prekey del ratchet dal baseline del **peer**
   nel `transcript_v2`, che il responder autentica `link_A_v2`,
   `bundle_header_A_v2` e `ika` (rifiutando se `ika` non è l'identità del bundle
   o il baseline manca dal transcript) e che la directory del peer è
   `(relay, channel, pid)` fissata dal link verificato. Le nuove sessioni
   richiedono un nuovo link/fingerprint fino a un separato design approvato di
   catena di bundle firmati. Se rifiutata, binding sessione/bundle, transcript e
   indirizzamento directory richiedono un nuovo design.
7. **Modello directory, catena e conservazione (sotto-decisioni separabili).**
   - **7a lotti e directory:** lotti firmati e hash-concatenati; baseline
     nell'header firmato immutabile e nel transcript; directory trasporto non
     fidato; rimozione delle entry best-effort; header conservati per
     `PREKEY_BATCH_HEADER_RETENTION` (30 giorni) e almeno `MAX_BATCH_WALK` lotti.
   - **7b walk e continuità:** `MAX_BATCH_WALK = 8`, verifica consecutiva mai a
     salto, fallimento chiuso oltre; motivazione della catena hash-concatenata
     rispetto a un head monotono; costo in byte e verifiche del §7.4.
   - **7c default e retention:** `PREKEY_BATCH_SIZE` 100 (bozza) / 8 POC,
     rifornimento al 20%, età 30 giorni, due lotti pubblicati più al massimo
     `MAX_PENDING` chiavi di lotti ritirati fissate da pending,
     `MAX_EPOCH_SKIP = 64`; nessuna cancellazione a orologio, `PREKEY_GRACE`
     ritirato.
   - **7d ripubblicazione:** dopo un drain della directory, ripubblicare le
     stesse entry firmate non consumate con rate limit/backoff
     `PREKEY_REPUBLISH_MIN_INTERVAL` (60 s); nuova keygen solo per consumo
     autenticato o policy.
   Se una sotto-decisione è rifiutata, il ciclo di vita directory/catena/limiti
   va riprogettato per la parte rifiutata.
8. **Politica di fallimento (sotto-decisioni separabili).**
   - **8a fail-closed:** nessun fallback alle chiavi statiche del bundle; errori
     espliciti unknown/expired/not-yet-valid/reuse/rollback/identity-binding/
     chain-walk/epoch-gap; nuovo accordo se irrecuperabile.
   - **8b esaurimento:** stallo del mittente all'esaurimento; drain della
     directory solo disponibilità con ripubblicazione idempotente; nessuna
     keygen forzata.
   - **8c `SEND_UNCERTAIN`:** staging d'uscita separato, ricezione consentita
     sullo stato di ricezione e sui flag, ricomposizione delle due risoluzioni
     come §5.4.
   - **8d `EpochGapError` e riordino:** epoca futura entro `MAX_EPOCH_SKIP` in
     pending; D1/`MAX_SKIP` valutato prima della classificazione per epoca;
     `EpochGapError` solo oltre la finestra; uscita dallo stallo via
     D1/overflow/`abandon()`.
   Se rifiutate, semantica di perdita/fallimento e stato terminale vanno
   riprogettate per la parte rifiutata.
9. **Nomi esatti di campi e criteri byte-level.** Approvare la semantica del §4
   e incaricare la revisione normativa di finalizzare nomi/codifica. Criteri di
   accettazione byte-level richiesti: schema esatto per ogni oggetto, insieme
   esatto delle chiavi, CBOR deterministico con le regole canoniche del POC
   (RFC 8949 §4.2.3), byte string grezze, interi big-endian a larghezza fissa
   dove specificato, regole di presenza/assenza (`ct_s` iff `pk_s`/`batch_s`,
   `ct_m` iff `pk_m`), lunghezze esatte per profilo, domini e overflow, vettori
   positivi e negativi byte-per-byte con hash attesi; nessuna implementazione
   finché la revisione normativa non fissa questi punti. `pk_m` è chiuso in
   questa proposta: è sempre presente se e solo se `ct_m` è presente ed è uguale
   a `mkid`; non è più una questione aperta. Se rifiutata, nomi e criteri v2
   restano indefiniti, il design non può passare all'implementazione e serve un
   redesign della codifica.
10. **Confini di ambito.** Confermare che Q1, storage/zeroizzazione di
    produzione, hardening del relay, anti-spam, rotazione automatica del bundle,
    tetto globale di memoria/eviction, futura minimizzazione dei metadati e
    qualsiasi schema di prekey McEliece fresche restano workstream di follow-up
    separati. Le garanzie di uscita dallo stallo (D1/pending) e i limiti di chain
    walk/ripubblicazione sono nel protocollo e non dipendono da anti-spam o
    hardening del relay; il DoS oltre i limiti di protocollo resta fuori scope.
    Se rifiutata, i confini di scope vanno rinegoziati esplicitamente e le parti
    rientranti richiedono nuovo design.

## 11. Limitazioni e follow-up

- **Chiave McEliece di lunga durata (limitazione proposta):** nessuna forward
  secrecy per la sola famiglia McEliece contro la compromissione della sua
  chiave segreta di lunga durata; la sicurezza ibrida si affida alle componenti
  curva e reticolare fresca. Uno schema di prekey McEliece fresche è rinviato,
  con i costi quantificati nel §3.1, e richiederebbe un design separato e
  un'analisi dei costi.
- **Post-compromise security ritardata (limitazione dichiarata):** dopo una
  compromissione dello stato del destinatario, chiavi di prekey non consumate
  espongono fino a `2 * PREKEY_BATCH_SIZE` confini successivi (fino a circa
  10.000 messaggi in `ROBUST-CANONICAL-V2` e 48 in `ROBUST-POC-TEST-V2`) prima
  che il mittente passi a un lotto post-compromissione; il limite in tempo
  dipende da orologio fidato, disponibilità della directory e attività del
  mittente e non è incondizionato (§3.1). Il threat model canonico deve recepire
  in Fase 1: l'assunzione 1 riguarda la caduta di una famiglia crittografica,
  non la compromissione dello stato dell'endpoint; le righe Forward secrecy e
  Post-compromise security devono dichiarare il limite FS di McEliece e la
  finestra PCS ritardata con la dipendenza da lotti freschi e rinnovo DH.
- **Binding dell'iniziatore e v1:** in v2 il responder autentica identità e
  baseline dell'iniziatore tramite `link_A_v2`/`bundle_header_A_v2`/`ika` nel
  `transcript_v2`; l'handshake v1 presenta la stessa lacuna, v1 resta congelato
  e la correzione v1 è un follow-up separato sul repository canonico (issue da
  aprire e collegare).
- **Q1 resta rinviato:** nessun contratto di ritrasmissione; la perdita
  permanente di un confine/input di prekey resta irrecuperabile: con traffico
  continuo porta a `DESYNCHRONIZED` entro `MAX_SKIP` messaggi o a overflow del
  pending, con eventi espliciti; se il mittente si ferma, la sessione resta in
  stallo con pending e richiede `abandon()` o un nuovo accordo.
- **Directory, catena, walk e ripubblicazione:** una directory non fidata può
  negare, esaurire od osservare fetch basati sul canale. `MAX_BATCH_WALK = 8`
  limita il walk a 8 header consecutivi (fino a circa `8 × (payload + 16.288)`
  byte e 8 verifiche composite in ROBUST; CPU da misurare in implementazione);
  la conservazione degli header è un'aspettativa di servizio non fidata. Un
  drain della directory viene assorbito con ripubblicazione idempotente e rate
  limitata delle entry non consumate, senza nuova keygen; restano possibili DoS
  di disponibilità e osservazione dei metadati. Anti-spam e privacy
  dell'accesso alla directory restano questioni canoniche aperte.
- **Metadati in chiaro e correlazione:** `ep`, `batch_s`, `pk_s` e `pk_m`
  nell'header sono visibili a relay e osservatori e correlabili con le entry
  della directory; è un tradeoff dichiarato per lookup e classificazione
  deterministici rispetto al v1 canonico, dove `ratchet_data` è dentro l'AEAD.
  Non c'è identità globale; una futura minimizzazione dei riferimenti è lavoro
  separato.
- **Memoria aggregata:** il limite è per `(own pid, kem)` e non esiste un tetto
  globale di protocollo; con 1.000 contatti ROBUST il solo store privato può
  raggiungere circa 444 MiB, più il materiale pubblico dei lotti (circa 110
  MiB). Un tetto globale e una politica di eviction appartengono allo storage di
  produzione (§10 #10); i deployment devono limitare i contatti attivi o
  applicare quote.
- **Trigger temporali e policy temporale:** i timer di 7/30 giorni della bozza
  canonica richiedono un orologio client fidato; il POC non ha ancora una storia
  di orologio di produzione/persistenza. I timestamp sono metadati di policy
  firmati, l'ordine della catena è autorevole e il destinatario non accetta né
  rifiuta un messaggio valido in base al proprio orologio e non cancella chiavi
  per orologio (`PREKEY_GRACE` ritirato). Gli hook di orologio deterministici
  sono solo per i test; la policy di skew/regressione richiede una decisione di
  produzione separata.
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
- Threat model: [`threat-model.md`](threat-model.md),
  [`threat-model.en.md`](threat-model.en.md)
- Design della macchina a stati del ratchet (Q1–Q5, `MAX_SKIP`, stato di
  ricezione limitato): `lateo-im/lateo-poc` `docs/ratchet-state-machine.md`
- Documenti di base POC: `lateo-im/lateo-poc` `AGENTS.md`, `ROADMAP.md`,
  `README.md`
- Piano di allineamento POC e matrice dei test dettagliata:
  `lateo-im/lateo-poc` `docs/fresh-pq-prekeys-alignment.md`
- Specifica Classic McEliece e libmceliece:
  <https://classic.mceliece.org/> e <https://lib.mceliece.org/>
- RFC 2119, RFC 5869, RFC 7748, RFC 8439, RFC 8949, RFC 9941
