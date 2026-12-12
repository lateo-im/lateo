# Lateo — Visione

**Versione 0.2 · Documento in evoluzione · Licenza del documento: CC BY-SA 4.0**

> *Lateo*, in latino, significa «rimango nascosto». È la promessa che facciamo
> alle conversazioni: ciò che non esiste non può essere sequestrato.

---

# Parte I — Per chi non è del mestiere

## Cos'è Lateo

Lateo è un'app di messaggistica che **non sa chi sei**. Niente numero di telefono,
niente email, niente nome utente. Per parlare con qualcuno scambi un link o un codice
QR: da quel momento la conversazione è vostra, e soltanto vostra.

I messaggi vengono cifrati sul tuo dispositivo e decifrati su quello del destinatario.
Il server è un semplice smistatore di pacchetti anonimi: non conosce i tuoi contatti,
non sa con chi parli, non sa cosa dici. Se un giorno venisse sequestrato, dentro ci
sarebbe pochissimo da prendere — perché il modo migliore di proteggere un'informazione
è non averla mai raccolta.

## Perché esiste

Le app di messaggistica moderne proteggono bene il contenuto dei messaggi. Ma restano
due problemi aperti.

**Il primo sono i metadati.** Oltre al contenuto, anche i metadati da soli rappresentano
un rischio non sostenibile: chi parla con chi, a che ora, con quale frequenza dice
moltissimo di una persona, e le app tradizionali costruiscono proprio questa mappa.
Lateo è progettato per non possederla affatto.

**Il secondo è il futuro della crittografia.** Gli algoritmi che oggi proteggono le
comunicazioni potrebbero crollare sotto i nostri piedi: i computer quantistici stanno
avanzando, e i modelli di intelligenza artificiale hanno iniziato a trovare debolezze
matematiche che nessuno aveva visto prima. Non sappiamo quale algoritmo cederà per
primo, né quando. Lateo risponde con una regola semplice: **non fidarsi mai di un
solo algoritmo**. Ogni conversazione è protetta da più sistemi crittografici diversi:
per leggerla, un avversario dovrebbe sconfiggerli tutti.

## Come funziona per te

- **Contatti**: nessuna ricerca di utenti. Scambi un link monouso (o un QR) con la
persona con cui vuoi parlare, e la verifichi su un canale che già conosci. Il link
contiene già tutto ciò che serve a riconoscersi: nessuno può inserirsi in mezzo.
- **Messaggi**: cifrati sul tuo dispositivo, con chiavi che nascono lì e non lo lasciano
mai. Ogni messaggio ha la stessa dimensione, così chi osserva la rete non può
indovinare nulla dalla lunghezza.
- **Tre livelli di protezione**, scelti quando crei una nuova identità:
- **Robust** — quella consigliata per tutti: algoritmi che hanno resistito per decenni.
- **Paranoid** — per giornalisti, attivisti e chi si considera un bersaglio sensibile.
- **Compliant** — per organizzazioni che devono rispettare standard governativi.

Il valore predefinito è quello giusto per quasi tutti: non devi capire di crittografia
per essere protetto bene.

## Cosa ti promettiamo — e cosa no

Promettiamo che i tuoi messaggi restino illeggibili per chi gestisce i server, per chi
intercetta la rete, e — per quanto la scienza di oggi consente di progettare — per chi
un giorno proverà a decifrarli con computer quantistici o nuove scoperte matematiche.

Non possiamo promettere l'impossibile: se il tuo telefono è infetto e qualcuno legge
il tuo schermo, nessuna app può salvarti. Chi osserva la tua connessione può vedere
*che* comunichi, non con chi né cosa. Se perdi il dispositivo senza un backup, perdi
la tua identità: è il prezzo di non avere un account da recuperare.

## Stato del progetto

Lateo è **un prodotto in via di sviluppo, per ora ancora sperimentale**. Il codice
e i documenti sono pubblici e chiunque può esaminarli. I rilasci sono pubblici fin dalle
prime versioni di prova: potrai usarlo, testarlo e dirci cosa non va, perché un prodotto
matura anche grazie a chi lo usa. Le verifiche di sicurezza esterne (gli *audit*) costano
molto: le finanzieremo con le donazioni, senza farne una condizione per rilasciare. Fino
ad allora la revisione avviene alla luce del sole, da parte di chiunque voglia guardare.
Preferiamo dirtelo chiaramente piuttosto che promettere certificazioni che non abbiamo.

---

# Parte II — Particolarismi tecnici

## 1. Contesto

La transizione post-quantistica è in corso (FIPS 203/204/205 del NIST), ma gli algoritmi
che il mondo sta adottando — ML-KEM e ML-DSA — poggiano su una sola famiglia matematica:
i reticoli. Il NIST stesso, nel 2025, ha selezionato HQC come riserva per questo motivo.
La crittoanalisi intanto accelera: nel 2026 un contributo di un modello AI ha portato al
ritiro del candidato firma HAWK, e i laboratori hanno iniziato a segnalare privatamente
debolezze scoperte dai propri modelli più avanzati. Nessuno sa quanto resisterà ciascuna
famiglia matematica, e alcuni avanzamenti potrebbero avvenire lontano dai riflettori.

A questo si somma il problema dei metadati: un'infrastruttura che costruisce un grafo
sociale lato server consegna a chiunque sequestri — o suborni — quel server la parte
più preziosa delle conversazioni.

Lateo nasce da due convinzioni:

1. **Non si può prevedere quale algoritmo cadrà per primo; si può progettare perché la
caduta di uno non sia catastrofica.**
2. **La privacy si protegge con l'architettura, non solo con la crittografia: ciò che il
server non sa non può essere sequestrato.**

## 2. Architettura in sintesi

- **Nessuna identità globale**: niente numeri di telefono, username o directory. Ogni
relazione è una coppia di code unidirezionali opache su relay ciechi (modello SimpleX).
Il contatto avviene solo tramite link monouso che incorporano le chiavi pubbliche:
la verifica dell'impronta è parte del protocollo, non un'opzione.
- **Tre profili crittografici selezionabili per conversazione**, decisi alla creazione
dell'identità: ROBUST (predefinito), PARANOID, COMPLIANT.
- **KEM ibridi multi-famiglia ovunque**: ogni segreto condiviso deriva da almeno due
famiglie matematiche indipendenti; l'avversario deve sconfiggerle tutte.
- **Post-quantum dentro il ratchet**, non solo nell'accordo iniziale: la forward secrecy
resiste anche a chi registra oggi per decifrare domani (Harvest Now, Decrypt Later).
- **Agility di progetto**: registro degli algoritmi versionato, negoziazione autenticata
anti-downgrade, formati dati estensibili.

## 3. Principi fondativi

**P1 — Diversificazione, non previsione.** La sicurezza non poggia su nessun singolo
problema matematico. Ogni profilo combina algoritmi di famiglie diverse (curve
ellittiche, reticoli di tipo NTRU, codici correttori): se una famiglia cade — per i
computer quantistici, per avanzamenti della crittoanalisi, anche per scoperte non
pubbliche — il segreto condiviso resta in piedi.

**P2 — Il track record è sicurezza.** Preferiamo lo schema con trenta o cinquant'anni
di attacchi falliti a quello con il margine teorico più ampio. I parametri si calibrano
sul costo: al massimo dove il costo si paga una volta (chiavi statiche, firme su chiavi),
sulla taglia più consolidata dove si paga a ogni messaggio; mai parametri che nessuno
abbia mai impiegato in produzione.

**P3 — Trasparenza radicale.** Pubblichiamo il *perché* di ogni scelta: threat model,
documenti di protocollo in stile RFC, rationale crittografico, vettori di test. La
fiducia si costruisce mostrando il lavoro, non dichiarandolo.

**P4 — Le chiavi nascono sul dispositivo e non lo lasciano mai.** Il server vede solo
chiavi pubbliche firmate; il client è l'unico titolare del materiale crittografico.

**P5 — Niente grafi sociali da rubare.** Se l'infrastruttura non sa chi parla con chi,
non c'è nulla da sequestrare né da subornare. La directory non esiste per costruzione:
non è una funzione mancante, è un'assicurazione.

**P6 — Ripudiabilità.** Nessuna firma sui messaggi: l'autenticità la garantiscono i MAC
del ratchet. Le firme esistono solo su chiavi (identity key, prekey bundle, software).

**P7 — Onestà ingegneristica.** Tre primitive offrono più superficie di implementazione
di una: usiamo librerie consolidate a tempo costante, combinatori volutamente semplici
(concatenazione + HKDF, mai costruzioni esotiche), versioni bloccate, revisione pubblica
del codice e — non appena le donazioni lo consentiranno — audit esterni indipendenti.
Diciamo apertamente che il rischio principale è l'implementazione, non l'algoritmo.

**P8 — Metadati minimi fino in fondo.** Riempimento a dimensione fissa per tutti i
messaggi; identificativi di profilo e algoritmi dentro la busta cifrata; relay senza
stato che trattano le code come blob opachi.

## 4. I tre profili

|  | **ROBUST** (predefinito) | **PARANOID** | **COMPLIANT** |
| --- | --- | --- | --- |
| KEM nell'accordo iniziale | X25519 + sntrup761 + Classic McEliece 6960119 | X448 + sntrup1277 + Classic McEliece 8192128 | X25519 + ML-KEM-1024 (+ HQC-192 opzionale, in attesa di FIPS 207) |
| Firme dell'identità | Ed25519 + SLH-DSA-192s (ibrida) | Ed448 + SLH-DSA-256s (ibrida) | Ed25519 + ML-DSA-87 (ibrida) |
| Cifrario simmetrico | ChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |
| Destinatari | tutti | giornalisti, dissidenti, obiettivi sensibili | organizzazioni governative e regolamentate |

Tutti i profili condividono: combinatore HKDF con separazione di dominio, double ratchet
con rinnovo post-quantistico a ogni epoca, chiavi segrete solo sul client, ripudiabilità.

- **ROBUST** punta su ciò che ha resistito: NTRU (1996), McEliece (1978), Curve25519
(2005), firme basate su hash (Lamport 1979, SLH-DSA). Nessun componente nato dopo il 2014.
- **PARANOID** applica il massimo dove il costo si paga una volta: il set di punta di
McEliece, la taglia più grande di sntrup, firme hash-based di categoria 5. Il costo
per messaggio resta contenuto perché ciò che è grande è statico.
- **COMPLIANT** risponde a un'esigenza concreta: per governi e aziende regolamentate
«non FIPS» equivale a «inesistente». Applichiamo quindi lo standard, con la possibilità
di aggiungere HQC come protocollo supplementare non basato sui reticoli NIST.

Cambiare profilo significa creare una nuova identità: è una conseguenza voluta
dell'equazione identità = crittografia.

## 5. Posizionamento rispetto allo stato dell'arte

|  | Signal | SimpleX | **Lateo** |
| --- | --- | --- | --- |
| Modello di identità | directory basata sul numero | nessuna identità, code pairwise | nessuna identità, code pairwise |
| Post-quantum | PQXDH + Triple Ratchet | sntrup761 nel ratchet (dal 2024) | ibrido multi-famiglia nel ratchet |
| Scommessa crittografica | un algoritmo NIST | un algoritmo non-NIST (sntrup) | **diversificazione esplicita per profilo** |
| Profili selezionabili | no | no | **sì, tre profili** |
| Trasparenza delle decisioni | documentazione tecnica | documentazione e rationale pubblici | rationale pubblico per ogni scelta |

Lateo non propone algoritmi nuovi: propone una *postura*. Assumere che qualche
famiglia matematica cadrà senza sapere quale, non fidarsi di nessuna da sola, e rendere
questa scommessa selezionabile, documentata e verificabile.

## 6. Roadmap

1. **Documenti fondativi**: visione, threat model, rationale crittografico, bozze di
protocollo. Prima in italiano, poi in inglese.
2. **Proof of concept aperto**: client minimale e relay, un solo profilo (Robust), codice
pubblico e vettori di verifica. Chiunque potrà provarlo gratuitamente e segnalare problemi.
3. **Beta aperta** con i tre profili e la selezione per conversazione. I rilasci sono
pubblici e incrementali, man mano che le funzionalità maturano: la maturità del prodotto
si misura anche su chi lo usa davvero.
4. **Audit esterno indipendente** del nucleo crittografico e del protocollo, non appena
le donazioni lo renderanno possibile. È un obiettivo importante, ma **non un prerequisito
di rilascio**: nel frattempo la garanzia è la revisione pubblica continua del codice.
5. **Infrastruttura comunitaria completa**: sito, repository, documentazione RFC e canali
di segnalazione coordinata delle vulnerabilità.

## 7. Cosa Lateo non è

- **Non è un prodotto finito**: è un prodotto in via di sviluppo, per ora ancora
sperimentale. Chi lo usa in questa fase lo saprà, e potrà contribuire a migliorarlo.
- **Non è "più sicuro di Signal"**: è *diversamente* sicuro, con una scommessa esplicita
e diversa. Chiunque deve poterla leggere e giudicare.
- **Non protegge dagli endpoint compromessi, dalle intercettazioni ambientali, dalla
coercizione.** Nessuna app lo fa. Il threat model indica con precisione dove finisce
la nostra protezione.

## 8. Licenze

- Documentazione: **CC BY-SA 4.0**.
- Codice: **AGPL-3.0**, la stessa scelta di Signal e SimpleX. Chiunque offra un servizio
basato su una versione modificata di Lateo dovrà pubblicarne il codice agli utenti
del servizio: nessuno potrà chiudere il lavoro della comunità dentro un prodotto
proprietario. Marchio e asset grafici restano esclusi dalla licenza del codice.