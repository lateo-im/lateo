# Lateo — Threat Model

**Versione 0.2 · Documento in evoluzione · Licenza del documento: CC BY-SA 4.0**

> Compagno della *Visione v0.2*. Principio guida: dichiarare con esattezza **cosa**
> proteggiamo, **da chi**, con quali **assunzioni** e — soprattutto — **dove finisce**
> la nostra protezione.

---

# Parte I — Per chi non è del mestiere

## Da chi ti protegge Lateo

- **Da chi gestisce i server.** I nostri server vedono solo pacchetti anonimi: non
  sanno chi sei, non sanno con chi parli, non possono leggere i messaggi. Se un server
  venisse sequestrato, o chi lo gestisce decidesse di comportarsi male, non troverebbe
  quasi nulla da consegnare.
- **Da chi intercetta la rete.** Chi osserva la tua connessione vede che stai usando
  Lateo, ma non con chi parli né cosa scrivi. I messaggi hanno tutti la stessa
  dimensione, per non lasciare indizi.
- **Da chi registra oggi per decifrare domani.** Alcuni avversari conservano il traffico
  cifrato di oggi in attesa di strumenti futuri capaci di decifrarlo. Le nostre chiavi
  si rinnovano di continuo e usano algoritmi resistenti ai computer quantistici: il
  materiale registrato resta un magazzino di dati illeggibili.
- **Dal futuro incerto della crittografia.** Se un giorno uno degli algoritmi che
  usiamo dovesse cedere, la conversazione resterà protetta dagli altri: nessun segreto
  dipende da una sola scommessa matematica.

## Da chi non possiamo proteggerti

- **Dal tuo dispositivo compromesso.** Se il telefono ha un virus che legge lo schermo
  o la tastiera, la cifratura non serve: i messaggi vengono letti prima di essere cifrati.
- **Dalla coercizione e dalle intercettazioni ambientali.** Microfoni, telecamere,
  minacce fisiche: fuori dalla portata di qualunque app.
- **Dall'osservazione dei volumi di traffico.** Chi controlla la rete può notare *che*
  comunichi e *quando*, anche se non con chi né cosa. Lo attenuiamo, non lo eliminiamo.
- **Dalla perdita del dispositivo senza backup.** Non esiste un account da recuperare:
  la tua identità vive solo sul tuo dispositivo e nei tuoi backup.

## Se arriva un computer quantistico

Gran parte della crittografia oggi in uso (RSA, curve ellittiche) diventerebbe
decifrabile. Lateo usa anche algoritmi progettati per resistere a quel giorno, e li
rinnova dentro ogni conversazione: non soltanto all'inizio, quando ci si scambia il
primo contatto, ma per tutta la vita della chat. È la differenza tra chiudere la porta
una volta e continuare a cambiare la serratura.

## Le nostre promesse, scritte in chiaro

Nessuna app seria promette «sicurezza assoluta». Noi promettiamo di dirti sempre da chi
ti proteggiamo e da chi no, di pubblicare le nostre scelte e le loro motivazioni, e di
sottoporre il codice a revisione pubblica e — quando le donazioni lo permetteranno — a
verifiche esterne indipendenti.

---

# Parte II — Particolarismi tecnici

## 1. Scopo

Il documento copre i client (app di messaggistica), i relay che ospitano le code, il
protocollo di contatto (link/QR monouso), il meccanismo delle prekey e la libreria
crittografica di riferimento. Copre la messaggistica testuale uno-a-uno e di gruppo;
chiamate vocali e trasferimento file condividono la stessa base ma restano fuori scope
in questa versione.

## 2. Asset e garanzie richieste

| Asset | Garanzia |
|---|---|
| Contenuto dei messaggi | Confidenzialità contro avversari classici, quantistici futuri e crittoanalisi assistita da AI |
| Contenuto storico | Forward secrecy: una compromissione attuale non decifra il passato |
| Contenuto successivo a una compromissione | Post-compromise security tramite ratchet (recupero) |
| Relazioni tra utenti | Non deducibili dal server né da un osservatore di rete |
| Identità degli utenti | Nessuna identità globale; pseudonimi pairwise non correlabili |
| Autenticità del contatto | Verifica fuori banda non opzionale (impronta nel link) |
| Posizione giuridica dell'autore | Ripudiabilità: nessuna firma sui messaggi |
| Continuità del servizio | Disponibilità ragionevole contro DoS e spam |

## 3. Attori

- **A1 — Osservatore globale passivo** (stato, «collect it all»): registra traffico su
  larga scala oggi, per decifrarlo quando ne avrà i mezzi (HNDL).
- **A2 — Avversario di rete attivo**: uomo nel mezzo, iniezione, modifica, replay,
  tentativi di downgrade della negoziazione.
- **A3 — Operatore malizioso o coercito**: controlla relay e server prekey; può
  registrare, alterare, rifiutare il servizio.
- **A4 — Compromissione dell'endpoint**: malware sul dispositivo, sequestro fisico,
  analisi forense dello stato a riposo.
- **A5 — Avversario crittoanalitico avanzato**: laboratori statuali o industriali con
  modelli AI non pubblici; capace di sconfiggere **una famiglia matematica** (reticoli
  strutturati, codici, curve) entro la vita dei dati, possibilmente *senza renderlo noto*.
- **A6 — Contatto ostile o spammer**: abusa del meccanismo di contatto.

## 4. Assunzioni fondative

Queste assunzioni reggono l'intero progetto. Sono dichiarate perché chiunque possa
giudicarle: sono il cuore del threat model.

1. **Caduta di una sola famiglia.** A5 potrà sconfiggere *al massimo una* delle famiglie
   matematiche in uso (reticoli ML-KEM/ML-DSA, codici, curve ellittiche), per via
   quantistica o per avanzamento della crittoanalisi. Conseguenza: ogni segreto condiviso
   deriva da almeno due famiglie indipendenti; la perdita di una lascia il segreto
   imprevedibile.
2. **La scoperta può restare segreta.** Un avversario statale potrebbe non pubblicare
   il proprio risultato. Conseguenza: nulla dipende dalla notizia del cedimento —
   l'ibrido protegge anche contro chi sa e non dice.
3. **Computer quantistici capaci di Shor entro la vita dei dati.** Per dati che devono
   restare segreti oltre vent'anni (governi, sanità, giornalismo) si assume la caduta
   di ECC e RSA. Conseguenza: componente post-quantistica obbligatoria e rinnovo continuo
   dentro il ratchet, non soltanto nell'accordo iniziale.
4. **L'implementazione è il punto debole.** La storia recente — side channel, riuso dei
   nonce, generatori casuali difettosi — mostra che i sistemi crollano più spesso per
   difetti di codice che per matematica. Conseguenza: librerie consolidate a tempo
   costante, combinatori semplici, versioni bloccate, vettori di test pubblici,
   revisione pubblica del codice e audit esterni appena finanziabili.
5. **Il server non è fidato.** Tutto ciò che il server conosce può essere sequestrato o
   subornato. Conseguenza: l'architettura riduce al minimo ciò che il server *può* sapere.
6. **L'endpoint è responsabilità dell'utente.** Lateo limita ciò che un dispositivo
   sequestrato può rivelare (forward secrecy, cancellazione dello stato), ma non protegge
   da malware con privilegi né dall'osservazione diretta dello schermo.

## 5. Obiettivi di sicurezza e meccanismi

| Obiettivo | Meccanismo |
|---|---|
| Confidenzialità contro il quantum | Componente post-quantistica (sntrup / ML-KEM / McEliece) in ogni accordo iniziale |
| Sopravvivenza alla caduta di una famiglia | Combinatore AND: HKDF(ss₁‖ss₂‖ss₃‖ID algoritmi‖transcript) |
| Forward secrecy | Double ratchet + prekey monouso + rinnovo PQ a ogni epoca |
| Post-compromise security | Re-key continuo del ratchet; recupero dopo esposizione |
| Anti-MITM sul contatto | Link monouso con impronta incorporata; verifica fuori banda non opzionale |
| Anti-downgrade | ID di profilo e algoritmi dentro il KDF e nel transcript; nessuna negoziazione mediata dal server |
| Minimizzazione dei metadati | Nessuna identità globale, code opache, riempimento a dimensione fissa, busta cifrata |
| Ripudiabilità | Nessuna firma sui messaggi; solo MAC del ratchet |
| Anti-replay | Nonce e contatori derivati dalla catena del ratchet |

## 6. Fuori scope, dichiarato apertamente

- **Malware con privilegi sull'endpoint**: fuori dalla portata di qualunque app.
- **Analisi del traffico su scala globale** (volumi, tempi, presenza): mitigata con
  riempimento e code opache, non risolta. Un osservatore globale vede *che* comunichi,
  non *con chi né cosa*.
- **Coercizione fisica dell'utente.**
- **Blocco totale della rete**: l'infrastruttura è distribuita su relay indipendenti,
  ma non resiste a un embargo generalizzato della connettività.
- **Spam su scala economica**: il modello a code aperte espone i relay; si mitiga con
  limitazione di frequenza, code protette da password e indirizzi opzionali, ma resta
  un problema operativo da gestire in produzione.

## 7. Analisi per superficie d'attacco

### 7.1 Superficie crittografica

| Minaccia | Valutazione | Mitigazione |
|---|---|---|
| Caduta dei reticoli NIST (ML-KEM/ML-DSA) | Scenario A5 esplicito | Robust e Paranoid non li usano nei KEM (sntrup appartiene alla famiglia NTRU, distinta); Compliant perde una componente ma conserva X25519 |
| Caduta di NTRU/sntrup | Possibile avanzamento generale sui reticoli | Restano McEliece e X25519 |
| Caduta dei codici (McEliece/HQC) | 48 anni di attacchi falliti, non impossibile | Restano le componenti su reticoli e curve |
| Caduta classica di Curve25519 | Estremamente improbabile (noti solo attacchi generici) | Componente post-quantistica; in Paranoid X448 (224 bit classici) |
| Caduta di AES-256/ChaCha20 | 128 bit di margine contro Grover; primitive tra le più scrutinate esistenti | Chiavi a 256 bit ovunque: è l'ultima linea |

Nota metodologica: i profili coprono le cadute *singole* di famiglia, che è l'assunzione
n°1. Un avversario capace di sconfiggere *contemporaneamente* due famiglie indipendenti
violerebbe il sistema: lo dichiariamo esplicitamente fuori dalle assunzioni.

### 7.2 Superficie di protocollo

- **Downgrade della suite**: richiederebbe rompere il KDF, perché gli identificativi
  entrano nel transcript. Un peer che non supporta il profilo richiesto non stabilisce
  la sessione.
- **Sostituzione dei prekey bundle da parte del server (A3)**: rilevabile con la
  verifica fuori banda del link; i bundle sono firmati dall'identity key.
- **Replay di messaggi**: nonce e contatori derivano dalla catena; un replay non supera
  la verifica del MAC.
- **Riuso di prekey monouso**: il server rimuove la chiave pubblica al primo scarico;
  la firma del lotto tramite radice di Merkle impedisce sostituzioni selettive.

### 7.3 Superficie di implementazione

- **Side channel**: implementazioni di riferimento a tempo costante (liboqs, PQClean,
  implementazione canonica di Classic McEliece); revisione pubblica del codice e audit
  esterno indipendente non appena finanziabile.
- **Generazione casuale**: il fallimento del generatore locale compromette tutto; si
  usano solo sorgenti del sistema operativo documentate, e la generazione avviene sul
  client, mai sul server.
- **Gestione dei nonce**: il ratchet deriva chiavi per messaggio da contatori; il riuso
  del nonce è un difetto di implementazione, mitigato con vettori di test e fuzzing.
- **Superficie dell'ibrido**: tre codebase significano più codice da revisionare. Lo
  accettiamo in cambio della proprietà AND; il combinatore resta volutamente semplice.

### 7.4 Superficie dei metadati

- **Server (A3)**: vede code opache e blob; non sa chi le possiede né chi parla con chi.
  Il server prekey vede bundle firmati, non l'identità sottostante.
- **Osservatore di rete (A1)**: vede connessioni e volumi (uniformati dal riempimento).
  Non vede destinatari, contenuti né profilo, il cui ID resta dentro la busta cifrata.
- **Fingerprinting del profilo**: l'ID non viaggia in chiaro e la suite non è deducibile
  dalle dimensioni dei pacchetti.

### 7.5 Superficie operativa

- **Perdita del dispositivo (A4)**: le chiavi risiedono sul dispositivo; la forward
  secrecy limita i danni retrospettivi; il ripristino avviene da backup cifrato fuori
  banda, con procedura documentata.
- **Rotazione delle prekey**: gestita dal client; la parte privata di una prekey monouso
  resta sul client fino all'elaborazione del primo messaggio. La rotazione non intacca
  le sessioni esistenti.
- **Subornazione del gestore del relay**: per costruzione insufficiente a ottenere
  contenuti o relazioni (principi P5 e P8 della Visione).

## 8. Note per profilo

- **ROBUST**: protegge l'utente comune contro A1–A4; applica l'assunzione n°1 con due
  componenti fuori dagli standard NIST ma con track record molto lungo.
- **PARANOID**: per obiettivi ad alto rischio, con A5 come avversario primario. Parametri
  massimi dove il costo è ammortizzato; avvertenza esplicita che il massimalismo non
  sostituisce la disciplina operativa.
- **COMPLIANT**: per organizzazioni con vincoli normativi. Il protocollo supplementare HQC va
  etichettato «in attesa di FIPS 207» fino alla pubblicazione dello standard.

## 9. Agility e risposta agli incidenti

- Monitoraggio continuativo dei canali pubblici (CIRG, NIST, NSA/CISA, mailing list
  crittografiche) come processo ordinario, non come reazione alle notizie.
- Playbook di emergenza documentato: criteri di sostituzione di un algoritmo, tempistiche,
  comunicazione agli utenti, rotazione forzata.
- Ogni algoritmo del registro ha un successore designato già valutato.
- I rilasci sono pubblici e incrementali fin dal proof of concept, e ognuno è
  accompagnato da codice aperto, vettori di test e invito alla revisione. L'audit
  esterno indipendente del nucleo resta un obiettivo da finanziare con le donazioni:
  importante, ma non un prerequisito di rilascio.

## 10. Rischi aperti dichiarati

1. **McEliece in produzione è quasi inesplorato**: lo standard ISO è recente (giugno
   2026), le implementazioni oltre a quella di riferimento sono poche, e nessun
   messenger di massa lo ha mai impiegato. È la componente con meno precedenti, e per
   questo quella su cui concentreremo revisione e test.
2. **Incertezza sul quantum**: la data di arrivo di un computer quantistico capace di
   Shor è ignota; il progetto assume che avvenga entro la vita dei dati a lungo segreto.
3. **Incertezza sull'AI**: l'impatto della crittoanalisi assistita da intelligenza
   artificiale è imprevedibile; il progetto assume che colpisca una famiglia alla volta.
4. **Budget limitato**: le verifiche esterne indipendenti dipendono dalle donazioni.
   Nel frattempo la mitigazione è trasparenza totale: codice aperto, vettori di test,
   fuzzing, invito pubblico alla revisione.
5. **Complessità percepita della selezione**: tre profili aggiungono un concetto da
   spiegare; il valore predefinito deve essere corretto anche per chi non legge nulla.
6. **Spam ed economia dei relay**: questione aperta, da affrontare in beta.

## 11. Versionamento

Questo documento è versionato insieme alla Visione. Qualunque modifica alle assunzioni
della sezione 4 costituisce una revisione maggiore e richiede motivazione pubblica.
