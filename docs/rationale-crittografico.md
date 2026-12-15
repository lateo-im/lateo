# Lateo — Rationale crittografico

**Versione 0.1 · Documento in evoluzione · Licenza del documento: CC BY-SA 4.0**

> Compagno della *Visione* e del *Threat Model*. Questo documento spiega **perché**
> ogni algoritmo si trova al suo posto. Se una scelta cambia, cambia anche questa
> pagina: è il diario pubblico delle nostre decisioni crittografiche.

---

# Parte I — Per chi non è del mestiere

## La domanda a cui rispondiamo

La crittografia moderna funziona: nessuno, oggi, legge i messaggi cifrati bene. Ma tutta
la protezione poggia su problemi matematici che riteniamo difficili — e la storia
insegna che «difficile» non è una parola definitiva. I computer quantistici stanno
avanzando, e l'intelligenza artificiale ha cominciato a trovare debolezze che i
matematici non avevano visto. Nessuno può prometterti che l'algoritmo di oggi sarà
sicuro tra vent'anni. Noi non lo promettiamo: **progettiamo perché tu non debba
indovinare quale algoritmo resisterà**.

## L'idea centrale: tre costruttori, non uno

Immagina tre casseforti di tre costruttori diversi, con meccanismi che non hanno nulla
in comune. Il contenuto si apre soltanto con tutte e tre le chiavi insieme. Se domani
qualcuno scopre come scassinare un costruttore, le altre due casseforti restano chiuse.

È quello che facciamo con gli algoritmi: ogni conversazione combina schemi crittografici
di famiglie diverse, scelti perché nessuno è mai riuscito a sconfiggerli in decenni di
tentativi. Per leggere i tuoi messaggi, un avversario dovrebbe vincere contro tutte le
famiglie contemporaneamente. Non conosciamo nessuno, oggi, che sappia farlo.

## Perché preferiamo gli algoritmi «vecchi»

In crittografia la novità non è un pregio: è un rischio. Un algoritmo pubblicato l'anno
scorso ha avuto pochi occhi addosso; uno che resiste dal 1978 ha superato migliaia di
attacchi. Per questo nelle nostre scelte il criterio principale è il **tempo trascorso
sotto attacco senza cedere**, non la moda del momento.

## Perché non firmiamo i messaggi

Una firma digitale dimostra chi ha scritto qualcosa. Noi la usiamo soltanto sulle chiavi,
per riconoscere i contatti. Mai sui messaggi: così nessuno — nemmeno noi, nemmeno un
tribunale — può dimostrare che un messaggio l'hai scritto tu. Si chiama *ripudiabilità*,
ed è una proprietà che le conversazioni di persona hanno sempre avuto.

## Le chiavi restano tue

Tutte le chiavi segrete vengono generate sul tuo dispositivo e non lo lasciano mai. I
server vedono soltanto chiavi pubbliche e pacchetti anonimi. Non esiste un «account» da
recuperare: la tua identità sei tu, con il tuo dispositivo e i tuoi backup.

## I tre profili, in una frase ciascuno

- **Robust**: la scelta di tutti i giorni — algoritmi veterani, combinati tra loro.
- **Paranoid**: lo stesso impianto, con le taglie più grandi dove non costano nulla in
  velocità — per chi si considera un bersaglio.
- **Compliant**: gli algoritmi degli standard governativi americani, per le
  organizzazioni che devono dimostrare conformità.

---

# Parte II — Particolarismi tecnici

## 1. Il metodo: tre criteri

Ogni scelta di questo documento risponde a tre domande, in quest'ordine:

1. **Indipendenza**: la sicurezza del sistema deve reggere alla caduta di una singola
   famiglia matematica (assunzione n°1 del threat model). Quindi nessun segreto dipende
   da una sola famiglia.
2. **Track record**: a parità di altre condizioni vince lo schema con più anni di
   crittoanalisi fallita. Il tempo sotto attacco è la migliore evidenza disponibile.
3. **Dove si paga il costo**: parametri massimi dove il costo si sostiene una volta
   (chiavi statiche, firme su chiavi); taglie consolidate dove il costo si paga a ogni
   messaggio; parametri mai impiegati in produzione non si usano, perché manca loro
   proprio il criterio n°2.

## 2. Il combinatore degli ibridi

Tutti i profili fondono i segreti condivisi con una sola costruzione:

```
root_key = HKDF-Extract(salt = transcript_hash,
             IKM = ss_1 ‖ ss_2 ‖ ss_3 ‖ id_algoritmi)
```

- Il segreto finale è imprevedibile finché **almeno uno** dei componenti lo è: è una
  proprietà AND, il contrario della «catena che vale quanto il suo anello più debole».
- La concatenazione seguita da un KDF è il combinatore più studiato e più noioso che
  esista: lo scegliamo apposta. Nessun combinatore esotico, nessuna costruzione
  autocostruita.
- Gli identificativi degli algoritmi e il transcript della negoziazione entrano nel
  calcolo: un avversario non può spacciare un profilo per un altro né operare downgrade.
- L'ordine di concatenazione è canonico (lessicografico per ID algoritmo), identico sui
  due lati.
- I messaggi vengono cifrati **una sola volta**, con chiavi simmetriche derivate dal
  ratchet. Non cifriamo tre volte: la molteplicità sta nell'accordo delle chiavi, non
  nella cifratura del contenuto.

## 3. Curve ellittiche: X25519 e X448

**Ruolo.** Lo scambio Diffie–Hellman su curve è il componente più economico del sistema:
dà al ratchet la post-compromise security a costo quasi nullo, e contribuisce un segreto
indipendente dalle famiglie post-quantistiche. X25519 (RFC 7748) è lo schema con la
storia d'impiego più lunga e la letteratura più ampia della sua categoria.

**Limiti dichiarati.** Un computer quantistico capace di eseguire Shor sconfigge entrambe
le curve: per questo la componente su curve non è mai l'unica. X448, usato nel profilo
Paranoid, offre 224 bit di sicurezza classica contro i 128 di X25519: copre eventuali
scoperte *classiche* sulla famiglia di curve, non quelle quantistiche. Lo adottiamo
perché il suo costo — circa il doppio della CPU per operazione — è irrilevante nel
nostro protocollo.

## 4. sntrup761 e sntrup1277 (NTRU Prime)

**Perché NTRU e non ML-KEM nei profili Robust e Paranoid.** ML-KEM e sntrup appartengono
entrambi all'area dei reticoli, ma a famiglie distinte: ML-KEM si fonda su Module-LWE,
sntrup sul problema NTRU in un anello quoziente, con scelte progettuali esplicitamente
mirate a ridurre la superficie strutturale attaccabile. La famiglia NTRU risale al 1996:
è la più vecchia tra quelle post-quantistiche basate su reticoli.

**Track record.** sntrup761 è stato il metodo di scambio chiavi predefinito di OpenSSH
dal 2022 al 2025, in forma ibrida con X25519, ed è oggi specificato in RFC 9941 (2026).
Nessun altro schema post-quantistico non-NIST vanta una storia d'impiego paragonabile.
Anche nelle stime più conservative dei suoi autori, il costo degli attacchi noti contro
sntrup761 supera quello della ricerca esaustiva quantistica contro AES-256.

**Taglie.** sntrup761: chiave pubblica 1158 byte, ciphertext 1039 byte. sntrup1277:
2067 e 1847 byte. Nel profilo Robust usiamo il 761 (massimo track record); nel Paranoid
il 1277, coerentemente con la raccomandazione del documento IETF sui parametri NTRU
Prime di adottare la taglia più grande che l'applicazione può sostenere. Abbiamo escluso
le taglie intermedie (per esempio sntrup1013) perché prive di storia d'impiego.

## 5. Classic McEliece

**Perché.** È lo schema più conservativo esistente: McEliece 1978, variante Niederreiter,
su codici binari di Goppa. Quasi cinquant'anni di crittoanalisi, inclusi attacchi
quantistici, senza sorprese strutturali. Standard ISO/IEC 18033-2 (amendment 2) dal
giugno 2026.

**Perché qui funziona, mentre altrove no.** Il suo limite è la chiave pubblica: da
255 KB a 1,36 MB secondo il set. In un handshake TLS è un problema serio; nella nostra
architettura no, perché la chiave vive nel prekey bundle, scaricato una tantum per
contatto e ruotato con calma. I ciphertext, al contrario, sono minuscoli (96–240 byte):
per questo possiamo permetterci un rinnovo del contributo McEliece a intervalli regolari
dentro il ratchet, spedendo solo il ciphertext. Il costo si paga una volta, il beneficio
si riscuote per sempre.

**Set scelti.** 6960119 in Robust (categoria 5, set di punta); 8192128 in Paranoid
(massimo disponibile). Le chiavi segrete restano piccole; la generazione lenta avviene
sul client, in anticipo, con un pool di prekey.

**Backend di implementazione.** Per Classic McEliece usiamo
[libmceliece](https://lib.mceliece.org/), non più liboqs. La scelta riguarda la libreria,
non l'algoritmo: libmceliece è mantenuta attivamente dagli autori dell'implementazione
canonica, è dedicata al pubblico dominio e offre una piccola API C stateless, stabile e
basata sull'API SUPERCOP, adatta anche a essere richiamata via FFI. Il pin di versione e
i vettori di interoperabilità restano obbligatori: il backend non seleziona né modifica
la variante (`pc` o non-`pc`), il registro degli algoritmi o i formati wire.

La migrazione risponde anche a una decisione di Open Quantum Safe: liboqs 0.17 disabilita
Classic McEliece per default e ne prevede la rimozione in 0.18, salvo cambiamenti, perché
l'upstream integrato non è più mantenuto e per le recenti discussioni crittanalitiche.
Questo non equivale a dichiarare McEliece compromesso. Il percorso a due backend separati
riduce inoltre la superficie accoppiata: liboqs resta utilizzabile per le altre primitive,
senza dipendere dalla sua disponibilità futura di McEliece.

**Perché non HQC nel profilo Robust.** HQC non è un sostituto drop-in di McEliece. I suoi
ciphertext sono dell'ordine dei kilobyte, non delle poche centinaia di byte di McEliece:
sostituirlo cambierebbe sensibilmente costi e formati del ratchet. Inoltre HQC ha una
storia di crittoanalisi pubblica molto più breve e non offre lo stesso profilo
conservativo di una costruzione studiata dal 1978. La selezione NIST come algoritmo di
riserva e la futura standardizzazione FIPS 207 ne motivano il ruolo supplementare nel
profilo Compliant, non la sostituzione del componente Robust.

**Limiti dichiarati.** Pochissime implementazioni oltre a quella di riferimento, nessun
impiego precedente nella messaggistica di massa, manutenzione upstream discontinua nelle
librerie generaliste. Mitigazione: uso dell'implementazione canonica a tempo costante,
vendorizzazione, test vettoriali pubblici, concentrazione della revisione su questa
componente.

## 6. ML-KEM-1024 e HQC (profilo Compliant)

Il profilo Compliant esiste per chi deve dimostrare conformità agli standard federali
americani: per quelle organizzazioni, «non FIPS» equivale a «non acquistabile».
ML-KEM-1024 (FIPS 203, categoria 5) è quindi il componente post-quantistico di questo
profilo, affiancato da X25519.

HQC è disponibile come **protocollo supplementare opzionale**: selezionato dal NIST nel
marzo 2025 come riserva non basata sui reticoli, con riduzione di sicurezza al solo
problema QCSD, è in attesa della pubblicazione come FIPS 207 (prevista nel 2027). Fino
a quel momento va etichettato come tale, e la sua presenza non modifica la natura del
profilo.

## 7. Le firme

**KEM e firme sono problemi distinti.** I KEM stabiliscono segreti; le firme autenticano.
Per le firme adottiamo lo stesso principio AND degli ibridi KEM, con *firme composite*:
si firma due volte e la verifica richiede entrambe le firme valide, con etichette di
dominio che impediscono di separarle. È il modello già impiegato da OpenSSH per le firme
ML-DSA + Ed25519.

**Le nostre scelte.**

| Profilo | Firma dell'identità | Motivazione |
|---|---|---|
| Robust | Ed25519 + SLH-DSA-192s | SLH-DSA (FIPS 205) si fonda solo su funzioni hash: nessuna assunzione strutturale da sconfiggere |
| Paranoid | Ed448 + SLH-DSA-256s | Massima categoria standardizzata per le firme hash-based |
| Compliant | Ed25519 + ML-DSA-87 | ML-DSA (FIPS 204) è lo standard richiesto dalla conformità |

**Regole d'uso.**

- Le firme stanno **solo sulle chiavi** (identity key, prekey bundle, software). Mai sui
  messaggi: l'autenticità dei messaggi la danno i MAC del ratchet, e la ripudiabilità
  resta intatta.
- Le prekey monouso si firmano **a lotti**: una sola firma sulla radice di Merkle del
  lotto, non una per chiave. Così anche le firme SLH-DSA, grandi e lente, pesano poco.
- Per la firma del software e dei rilasci: LMS/XMSS (NIST SP 800-208), schemi hash-based
  con stato, solo lato rilascio e in ambiente controllato, perché il riuso di uno slot
  compromette la chiave.

## 8. Cifrario simmetrico

**ChaCha20-Poly1305** (RFC 8439) in Robust e Paranoid; **AES-256-GCM** in Compliant.
Entrambi con chiavi a 256 bit: contro l'algoritmo di Grover restano circa 128 bit di
sicurezza, margine più che sufficiente. ChaCha20 è a tempo costante in software su
qualunque piattaforma; AES-256-GCM beneficia dell'accelerazione hardware ed è lo
standard richiesto negli ambienti conformi.

Due decisioni deliberate:

- **Un solo AEAD per piattaforma**, non per conversazione: meno percorsi di codice, un
  solo spazio di nonce da disciplinare.
- **Nessuna doppia cifratura a strati.** Cifrare due volte con algoritmi diversi
  raddoppia gli spazi di nonce da gestire senza aggiungere protezione misurabile: il
  rischio realistico del simmetrico è la gestione dei nonce, e la complessità la aumenta.

## 9. KDF e funzioni hash

HKDF-SHA-512 per la derivazione delle chiavi e per il ratchet; SHA-512 o SHAKE256 dove
serva una funzione hash generica. Separazione di dominio per ogni uso (accordo iniziale,
combinatore, catene del ratchet, firme), transcript della negoziazione dentro il KDF.
Sono primitive con decenni di analisi e nessuna ipotesi strutturale nuova.

## 10. Il post-quantum dentro il ratchet

Proteggere soltanto l'accordo iniziale non basta: se il ratchet continuasse a rinnovarsi
solo con curve ellittiche, un avversario che registra il traffico e compromette una
chiave decifrerebbe tutto il seguito non appena disponesse di un computer quantistico.
La direzione dell'intero settore — SimpleX dal 2024 con sntrup761 a ogni passo del
ratchet, Apple con PQ3, Signal con SPQR/Triple Ratchet dal 2025 — conferma che il
rinnovo post-quantistico va *dentro* il meccanismo di ratchet.

La nostra costruzione:

- **a ogni messaggio**: ratchet DH su curve (economico, dà recupero dopo compromissione)
  e catena KDF;
- **a ogni epoca**: incapsulamento sntrup (circa 2–4 KB secondo il profilo);
- **a intervalli regolari**: nuovo ciphertext McEliece (226–240 byte) verso la chiave
  pubblica del bundle, che è statica e riutilizzabile in sicurezza per un KEM IND-CCA.

Il risultato: overhead per messaggio vicino a quello dei protocolli attuali, con
forward secrecy e post-compromise security valide anche contro avversari quantistici.

## 11. La calibrazione dei parametri

La regola, già enunciata nella Visione (P2), qui con le sue conseguenze concrete:

| Componente | Dove si paga il costo | Scelta |
|---|---|---|
| Chiave statica McEliece | Una tantum, nel bundle | Massima (6960119 / 8192128) |
| sntrup nel ratchet | A ogni epoca | 761 in Robust, 1277 in Paranoid |
| Firme SLH-DSA | Solo su chiavi, a lotti | 192s / 256s |
| AEAD | A ogni messaggio | 256 bit ovunque |
| Curve | A ogni messaggio | X25519 / X448 |

Esclusioni deliberate: taglie intermedie senza storia d'impiego (sntrup1013), schemi
troppo giovani per il criterio n°2 (firme isogeniche, KEM sperimentali), qualunque
parametro ridotto «per risparmiare» laddove il costo è già ammortizzato.

## 12. Cosa non facciamo

- Non inventiamo primitive, combinatori o protocolli nuovi: assembliamo componenti
  pubblici e studiati.
- Non cifriamo tre volte il contenuto né raddoppiamo il simmetrico.
- Non firmiamo i messaggi.
- Non generiamo chiavi sul server.
- Non usiamo algoritmi sperimentali nei profili di produzione: avranno uno spazio «lab»
  separato e dichiarato.
- Non promettiamo sicurezza assoluta: pubblichiamo threat model, limiti e rischi aperti.

## 13. Riferimenti

- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA): [csrc.nist.gov](https://csrc.nist.gov/publications/fips)
- NIST IR 8545 (selezione di HQC) e NIST IR 8547 (migrazione post-quantistica): [csrc.nist.gov](https://csrc.nist.gov/publications/nistir)
- NIST SP 800-208 (LMS/XMSS): [csrc.nist.gov](https://csrc.nist.gov/publications/sp800)
- Classic McEliece: [classic.mceliece.org](https://classic.mceliece.org) — standard ISO/IEC 18033-2:2026/AMD2
- libmceliece: [introduzione](https://lib.mceliece.org/), [API](https://lib.mceliece.org/api.html), [download e changelog](https://lib.mceliece.org/download.html), [pubblico dominio](https://lib.mceliece.org/license.html)
- Open Quantum Safe: [stato di Classic McEliece in liboqs](https://github.com/open-quantum-safe/liboqs/blob/main/docs/algorithms/kem/classic_mceliece.md) e [decisione TSC del 20 ottobre 2026](https://github.com/open-quantum-safe/tsc/blob/main/meetings/2026-10-20/minutes.md)
- NTRU Prime: [ntruprime.cr.yp.to](https://ntruprime.cr.yp.to)
- RFC 7748 (X25519/X448), RFC 8439 (ChaCha20-Poly1305), RFC 9941 (sntrup761 in SSH): [rfc-editor.org](https://www.rfc-editor.org)
- Open Quantum Safe (liboqs): [openquantumsafe.org](https://openquantumsafe.org)
- Signal: [signal.org/blog/pqxdh/](https://signal.org/blog/pqxdh/) e il blog su SPQR/Triple Ratchet
- SimpleX: [simplex.chat](https://simplex.chat) — documentazione del protocollo e del ratchet post-quantistico

---

*Documento da aggiornare a ogni revisione del registro degli algoritmi. Le modifiche alle
scelte qui motivate richiedono una nuova versione con motivazione pubblica.*
