# Richiesta a Reply – Resource group dedicato al servizio PKI

Data: 10/12/2026 · Autore: `<nome e ruolo>`

## Contesto e obiettivo

Chiediamo a Reply di predisporre un **resource group dedicato** al servizio PKI Innovalift dell'azienda. Il resource group va creato nella sottoscrizione Azure del progetto IoT, che Reply gestisce come partner CSP. Chiediamo anche di confermare che le policy e i permessi della sottoscrizione consentono il deploy.

**Assetto di riferimento:**
- il tenant Entra è quello **aziendale**;
- la sottoscrizione è gestita da Reply tramite il programma CSP;
- la relazione CSP è stata approvata dal tenant manager aziendale.

Di conseguenza tutte le identità coinvolte (operatori, gruppi, app registration, service principal della pipeline) vivono nel tenant aziendale e sono gestite dall'IT aziendale. Reply interviene sulle risorse Azure tramite l'accesso delegato come partner.

**Cos'è il servizio PKI.** È l'autorità di certificazione dell'azienda: emette i certificati X.509 dei gateway IoT durante il provisioning in fabbrica. La catena di certificati appartiene all'azienda:
- una Root CA offline, fuori da Azure;
- una CA intermedia, la cui chiave privata si trova in Azure Key Vault e non è esportabile.

Il DPS della piattaforma IoT si fida di questa intermedia. Quindi chiunque possa firmare con quella chiave può creare identità di dispositivo valide.

**Chi fa cosa.** Il servizio è distribuito come codice (template Bicep e pipeline Azure DevOps) e lo installiamo noi. A Reply chiediamo il resource group, i permessi e la verifica di compatibilità descritti sotto.

## Cosa chiediamo a Reply

1. **Un resource group dedicato**, separato da quelli della piattaforma IoT.
   - Nome proposto: `<prefix>-rg`, per esempio `acme-pki-rg`.
   - Regione: `<regione>`, per esempio West Europe.
   - Motivo: la PKI resta in vita per decenni e non deve seguire la creazione e la distruzione degli ambienti applicativi.
2. **La registrazione dei resource provider** a livello di sottoscrizione, se non sono già registrati. L'elenco è nella sezione *Requisiti della sottoscrizione*.
3. **Il ruolo Owner sul solo resource group**, oppure Contributor più User Access Administrator, per due identità del tenant aziendale:
   - l'operatore aziendale che esegue il deploy;
   - il service principal della pipeline Azure DevOps.

   Serve perché il template crea assegnazioni di ruolo e un lock di cancellazione, cosa che il solo ruolo Contributor non consente.
4. **La verifica delle Azure Policy** assegnate alla sottoscrizione o al management group, confrontandole con la configurazione del template, con l'elenco delle eventuali esenzioni necessarie.
5. **Una risposta scritta alle domande di valutazione** (sezione dedicata), in particolare su accesso privilegiato e continuità della sottoscrizione.

## Risorse create nel resource group

Tutte le risorse vengono create dai template `iac/acr.bicep` e `iac/main.bicep` del servizio. I nomi derivano dal prefisso.

| Risorsa | Nome | Configurazione rilevante |
| --- | --- | --- |
| Container Registry | `<registry>` | SKU Basic, utente admin disabilitato, pull tramite managed identity (AcrPull). Usa ACR Tasks (`az acr build`) |
| Managed identity (user-assigned) | `<prefix>-id` | È l'unica identità con il ruolo *Key Vault Crypto User* sul vault: può solo firmare |
| Key Vault | `<prefix>-kv` | SKU Standard, autorizzazione RBAC, soft-delete di 90 giorni, **purge protection attiva**, accesso di rete pubblico |
| Azure SQL server + database | `<prefix>-sql` / `pki-ledger` | Solo autenticazione Entra (gruppo admin aziendale), TLS 1.2, regola firewall "Allow Azure services" (0.0.0.0), database Basic (S0 in futuro) |
| Log Analytics + Application Insights | `<prefix>-*` | Piano PerGB2018, retention di 90 giorni |
| Container Apps environment + Container App | `<prefix>-app` | Ingress HTTPS pubblico sul dominio predefinito di Container Apps: le stazioni di fabbrica chiamano il servizio da internet con token Entra del tenant aziendale |
| Alert + action group | – | Alert sulle emissioni anomale, con notifica email |
| Resource lock | `<prefix>-do-not-delete` | CanNotDelete sull'intero resource group |

Nessun segreto è memorizzato nelle risorse o nei parametri. SQL e Key Vault vengono raggiunti con la managed identity; la pipeline usa la workload identity federation.

## Permessi e identità

| Chi | Ruolo | Ambito | Durata |
| --- | --- | --- | --- |
| Operatore aziendale del deploy | Owner (oppure Contributor + User Access Administrator) | Resource group PKI | Permanente, oppure tramite PIM su richiesta |
| Service principal della service connection Azure DevOps (workload identity federation) | Owner | Resource group PKI | Permanente |
| Operatore della cerimonia della CA intermedia | Key Vault Crypto Officer + Key Vault Crypto User | Key Vault `<prefix>-kv` | **Temporanea**: rimossa a fine cerimonia |
| Managed identity `<prefix>-id` | Key Vault Crypto User, AcrPull | Key Vault, registry | Creata dal template |
| Gruppo Entra "PKI SQL admins" | Amministratore Entra del SQL server | SQL server | Creato dal template |

**Attività Entra nel tenant aziendale.** Le esegue l'IT aziendale, non Reply:
- creare un **gruppo di sicurezza** per l'amministrazione SQL;
- creare l'**app registration** "Innovalift PKI API" (single tenant, scope `access_as_user`, app role `pki.sign`) e dare il consenso all'app della stazione di provisioning. Serve il ruolo Application Administrator o Cloud Application Administrator;
- creare l'**app registration per la service connection** della pipeline, automaticamente da Azure DevOps oppure a mano da un amministratore.

A livello di sottoscrizione non chiediamo alcun ruolo per le identità aziendali. L'unica eccezione è la registrazione dei provider, se non la esegue Reply.

## Requisiti della sottoscrizione

**Resource provider da registrare:**
- `Microsoft.App`
- `Microsoft.ContainerRegistry`
- `Microsoft.KeyVault`
- `Microsoft.Sql`
- `Microsoft.OperationalInsights`
- `Microsoft.Insights`
- `Microsoft.ManagedIdentity`

**Regione.** Deve offrire Azure Container Apps e Azure SQL Database alla sottoscrizione. Alcune regioni rifiutano nuovi SQL server con l'errore `RegionDoesNotAllowProvisioning`.

**ACR Tasks.** Deve essere disponibile (`az acr build`). In alternativa costruiamo l'immagine con Docker.

**Azure Policy.** La configurazione del template potrebbe scontrarsi con policy comuni negli ambienti gestiti. Chiediamo di verificare in particolare:

- Key Vault e SQL con **accesso di rete pubblico** abilitato (conflitto con policy come "disable public network access" o "private endpoint required");
- la regola firewall SQL **"Allow Azure services" (0.0.0.0)**;
- la Container App con **ingress esterno** pubblico;
- Log Analytics con **chiavi condivise** (local auth), usate dal Container Apps environment;
- il Container Registry senza restrizioni di rete, SKU Basic;
- **tag obbligatori**, **regioni consentite**, **SKU consentiti**;
- policy che impediscono **resource lock** o **role assignment** a livello di resource group.

Per ogni policy in conflitto indicate l'effetto (Deny, Audit o Modify). Valuteremo insieme se chiedere un'esenzione mirata sul resource group o adattare il deploy.

## Vincoli di sicurezza

**Chi controlla la sottoscrizione può firmare.** Chi è Owner o User Access Administrator sulla sottoscrizione o sul management group può assegnarsi il ruolo *Key Vault Crypto User* sul vault. Con quel ruolo può usare la chiave intermedia ed emettere certificati che il DPS accetta: la chiave non è esportabile, ma è utilizzabile.

Questo vale anche per l'accesso delegato di Reply come partner CSP. Questo accesso passa da due canali:
- l'assegnazione di ruolo del partner sulla sottoscrizione (il gruppo agenti del partner, che compare come *foreign principal*);
- i ruoli Entra previsti dalla relazione GDAP approvata dal tenant manager.

Per questo chiediamo:

- l'elenco delle identità con ruoli privilegiati che si applicano anche al resource group, cioè persone, gruppi, service principal e accessi delegati CSP/GDAP, con il dettaglio dei ruoli della relazione GDAP;
- che l'accesso privilegiato di Reply sia **just-in-time** (PIM o equivalente), tracciato e motivato;
- di non assegnare ruoli Key Vault (Administrator, Crypto Officer, Crypto User) a identità Reply senza una richiesta scritta dell'azienda;
- la possibilità di attivare un **alert sull'Activity Log** per le assegnazioni di ruolo e le modifiche sul vault, notificato all'azienda.

**Continuità.** La Root CA ha una validità di 25 anni, la CA intermedia di circa 5. La chiave intermedia esiste solo in quel Key Vault. Se la sottoscrizione viene cancellata o sospesa, la chiave va persa allo scadere della retention di 90 giorni. Con la Root offline si può firmare una nuova intermedia, ma va poi ricaricata su ogni DPS e aggiornata (nuovo pin) su ogni stazione.

Poiché tenant e risorse sono dell'azienda, in caso di cambio del partner CSP chiediamo un trasferimento della sola fatturazione, senza spostare la sottoscrizione o le risorse.

**Lock e cancellazioni.** Reply non deve rimuovere il lock CanNotDelete sul resource group senza un accordo con l'azienda, anche durante attività di pulizia o riorganizzazione della sottoscrizione.

## Domande per la valutazione

| # | Area | Domanda | Risposta Reply |
| --- | --- | --- | --- |
| 1 | Tenant | Ci confermate che la sottoscrizione è collegata al tenant Entra aziendale e che nessuna risorsa PKI verrà creata in un tenant Reply? | |
| 2 | Tipo di sottoscrizione | La sottoscrizione è a pagamento e ha ACR Tasks disponibile? | |
| 3 | Accesso privilegiato | Quali identità Reply hanno Owner o User Access Administrator sulla sottoscrizione o sul management group? Quali ruoli Entra comprende la relazione GDAP? Con quale modello di attivazione (permanente, PIM)? | |
| 4 | Policy | Quali Azure Policy assegnate entrano in conflitto con la configurazione descritta? Sono possibili esenzioni sul solo resource group PKI? | |
| 5 | Rete | Esistono vincoli di rete (private endpoint obbligatori, hub-spoke, firewall in uscita) che impediscono l'ingress pubblico su Container Apps e l'accesso pubblico a Key Vault e SQL? | |
| 6 | Permessi | Potete assegnare il ruolo Owner sul resource group all'operatore aziendale e al service principal della pipeline, entrambi del tenant aziendale? | |
| 7 | Entra | Ci confermate che gruppo SQL e app registration li crea l'IT aziendale, e che Reply non ha bisogno di ruoli Entra aggiuntivi per questo progetto? | |
| 8 | Continuità | Se il contratto CSP termina o cambia, la sottoscrizione resta all'azienda con un trasferimento della sola fatturazione? Con quale preavviso? | |
| 9 | Sospensione | Quali sono le condizioni e i tempi di una sospensione della sottoscrizione per mancato pagamento o per fine del budget? | |
| 10 | Monitoraggio | È possibile inoltrare l'Activity Log del resource group a un workspace o a un indirizzo aziendale? | |
| 11 | Costi | I costi del resource group sono rendicontabili separatamente (tag o centro di costo)? | |
| 12 | Supporto | Chi apre i ticket di supporto Microsoft per le risorse PKI (per esempio per la capacità SQL nella regione)? | |

## Costi indicativi e prossimi passi

Le risorse sono poche e piccole: SQL Basic, Container Registry Basic, Key Vault Standard, Container Apps a consumo e Log Analytics a volume. La stima approssimativa è di alcune decine di euro al mese, dovute soprattutto a SQL, registry e log. Va confermata con il calcolatore prezzi di Azure nella regione scelta.

Prossimi passi:

- [ ] Reply risponde alle domande di valutazione e segnala le policy in conflitto.
- [ ] Azienda e Reply si accordano su esenzioni o adattamenti e sul modello di accesso privilegiato.
- [ ] Reply crea il resource group e registra i provider.
- [ ] L'IT aziendale crea il gruppo SQL e le app registration nel tenant aziendale.
- [ ] Reply assegna il ruolo Owner sul resource group all'operatore aziendale e al service principal della pipeline.
- [ ] L'azienda esegue il deploy (pipeline Azure DevOps) e le cerimonie della Root e dell'intermedia.
- [ ] Azienda e Reply verificano insieme che sul vault l'unico principal con ruoli crittografici sia la managed identity del servizio.
