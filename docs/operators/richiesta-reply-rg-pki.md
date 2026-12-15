# Richiesta a Reply – Resource group dedicato al servizio PKI

Data: 15/12/2026 · Autore: `<nome e ruolo>` · Versione: 2

## Sintesi

Accettiamo la proposta di Reply: un **resource group dedicato** al servizio PKI, creato **all'interno della sottoscrizione già in uso per l'infrastruttura IoT** (`Vimec AIOT`).

Questo documento contiene:
- l'elenco delle attività che chiediamo a Reply, nella sezione *Attività richieste a Reply*;
- le attività a carico dell'azienda;
- le condizioni necessarie perché la PKI resti isolata pur condividendo la sottoscrizione con la piattaforma IoT.

## Contesto

**Assetto di partenza**
- Il tenant Entra è quello **aziendale**.
- La sottoscrizione `Vimec AIOT` è gestita da Reply tramite il programma CSP. La relazione è stata approvata dal tenant manager aziendale.
- Tutte le identità coinvolte vivono nel tenant aziendale e sono gestite dall'IT aziendale: operatori, gruppi, app registration e service principal della pipeline.

**Cos'è il servizio PKI.** È l'autorità di certificazione dell'azienda: emette i certificati X.509 dei gateway IoT durante il provisioning in fabbrica. La catena di certificati è propria dell'azienda:
- una **Root CA offline**, che non sta in Azure;
- una **CA intermedia**, la cui chiave privata si trova in Azure Key Vault e non è esportabile.

Il DPS della piattaforma IoT si fida di questa intermedia. Quindi **chi può firmare con quella chiave può creare identità di dispositivo valide**.

**Chi installa cosa.** Il servizio è distribuito come codice (template Bicep e pipeline Azure DevOps) e lo installa l'azienda. A Reply chiediamo il resource group, i permessi, la verifica di compatibilità con le policy e le garanzie descritte sotto.

## Cosa cambia condividendo la sottoscrizione IoT

Con un resource group in una sottoscrizione condivisa, i permessi assegnati **a livello di sottoscrizione o di management group valgono anche sul resource group PKI**. Ne seguono quattro conseguenze, coperte dalle attività R5–R9:

1. **Accesso alla chiave.** Chi è Owner o User Access Administrator sulla sottoscrizione può assegnarsi il ruolo *Key Vault Crypto User* sul vault e firmare con la chiave intermedia. Sono in questa situazione:
   - le persone del team IoT;
   - le identità Reply che accedono come partner CSP (il gruppo agenti del partner, che compare come *foreign principal*, e i ruoli previsti dalla relazione GDAP);
   - i service principal delle pipeline IoT.

   Anche chi ha Contributor o Key Vault Contributor a livello di sottoscrizione può modificare la configurazione del vault. Va quindi incluso nella revisione.
2. **Policy.** Le Azure Policy della sottoscrizione IoT si applicano anche alla PKI. Policy pensate per l'infrastruttura IoT, come i private endpoint obbligatori, possono bloccare il deploy della PKI o la sua raggiungibilità dalle stazioni di fabbrica.
3. **Ciclo di vita.** La Root CA ha una validità di 25 anni, la CA intermedia di circa 5. La chiave intermedia esiste solo in quel Key Vault. Se la sottoscrizione IoT viene riorganizzata, sospesa o cancellata, la PKI la segue: dopo 90 giorni di retention la chiave va persa. Servirebbe allora una nuova intermedia firmata con la Root offline, da ricaricare su ogni DPS e da aggiornare come riferimento (pin) su ogni stazione.
4. **Automazioni e pulizie.** Script, pipeline o attività di pulizia che agiscono sull'intera sottoscrizione possono toccare il resource group PKI. Il lock CanNotDelete protegge dalle cancellazioni ma non dalle modifiche.

## Attività richieste a Reply

| # | Attività | Dettaglio | Quando |
| --- | --- | --- | --- |
| R1 | Creare il resource group | Nome `<prefix>-rg`, regione `<regione>`, nella sottoscrizione `Vimec AIOT`. Tag: `workload=pki`, `owner=<referente aziendale>`, più i tag obbligatori della sottoscrizione | Subito |
| R2 | Registrare i resource provider | `Microsoft.App`, `Microsoft.ContainerRegistry`, `Microsoft.KeyVault`, `Microsoft.Sql`, `Microsoft.OperationalInsights`, `Microsoft.Insights`, `Microsoft.ManagedIdentity` (solo quelli non già registrati) | Subito |
| R3 | Verificare la disponibilità nella regione | Azure Container Apps, Azure SQL Database (nessun `RegionDoesNotAllowProvisioning`) e ACR Tasks (`az acr build`) per la sottoscrizione | Subito |
| R4 | Analizzare le Azure Policy | Confrontare le policy assegnate a sottoscrizione e management group con la configurazione nella sezione *Configurazione delle risorse*. Per ogni conflitto indicare nome ed effetto (Deny, Audit o Modify) e proporre un'esenzione limitata al resource group PKI | Prima del deploy |
| R5 | Assegnare il ruolo Owner sul resource group | Solo sul resource group, non sulla sottoscrizione. Destinatari: (a) l'operatore aziendale `<UPN>`; (b) il service principal della service connection Azure DevOps, di cui forniremo l'Object ID dopo averlo creato | (a) subito, (b) su nostra richiesta |
| R6 | Elencare gli accessi privilegiati ereditati | Elenco di persone, gruppi, service principal e accessi CSP/GDAP con ruolo Owner, User Access Administrator, Contributor o Key Vault Contributor su sottoscrizione o management group, compresi i service principal delle pipeline IoT. Per ciascuno: chi è, perché ha quel ruolo, se è permanente o just-in-time | Prima del deploy |
| R7 | Ridurre gli accessi privilegiati | Rendere just-in-time (PIM o equivalente) i ruoli permanenti dell'elenco R6 dove possibile. Non assegnare ruoli Key Vault (Administrator, Crypto Officer, Crypto User) a identità Reply o IoT senza una richiesta scritta dell'azienda | Prima della cerimonia dell'intermedia |
| R8 | Attivare un alert sull'Activity Log | Alert su assegnazioni e rimozioni di ruolo, modifiche al Key Vault e rimozione del lock, con ambito il resource group PKI. Notifica a `<casella aziendale>` | Prima della cerimonia dell'intermedia |
| R9 | Escludere il resource group PKI da automazioni e pulizie | Escludere il resource group da script di pulizia, riorganizzazioni e pipeline IoT che agiscono sull'intera sottoscrizione. Non rimuovere il lock `<prefix>-do-not-delete` senza accordo scritto | Continuativo |
| R10 | Garantire la continuità | Confermare per iscritto: in caso di fine o cambio del contratto CSP si trasferisce solo la fatturazione, senza spostare sottoscrizione o risorse; preavviso minimo; condizioni e tempi di un'eventuale sospensione della sottoscrizione; comunicazione preventiva di ogni riorganizzazione della sottoscrizione `Vimec AIOT` | Prima del deploy |
| R11 | Separare i costi | Rendicontare separatamente i costi del resource group PKI, tramite tag o centro di costo | Al primo ciclo di fatturazione |

## Attività a carico dell'azienda

| # | Attività | Chi |
| --- | --- | --- |
| A1 | Creare il gruppo di sicurezza Entra "PKI SQL admins" | IT aziendale |
| A2 | Registrare l'app "Innovalift PKI API" (single tenant, scope `access_as_user`, app role `pki.sign`) e dare il consenso all'app della stazione di provisioning | IT aziendale (Application Administrator) |
| A3 | Configurare Azure DevOps: service connection con workload identity federation e scope sul solo resource group PKI, secure file, variable group, environment con approvazione, pipeline | Team PKI aziendale |
| A4 | Eseguire il deploy dell'infrastruttura e le migrazioni del database | Team PKI aziendale |
| A5 | Eseguire le cerimonie della Root CA (offline) e della CA intermedia | Team PKI aziendale e custodi |
| A6 | Rimuovere i ruoli temporanei sul Key Vault dopo la cerimonia e verificare, insieme a Reply, che l'unico principal con ruoli crittografici sul vault sia la managed identity del servizio | Team PKI aziendale e Reply |

## Configurazione delle risorse

Tutte le risorse vengono create dai template `iac/acr.bicep` e `iac/main.bicep` del servizio. I nomi derivano dal prefisso.

| Risorsa | Nome | Configurazione rilevante per le policy |
| --- | --- | --- |
| Container Registry | `<registry>` | SKU Basic, utente admin disabilitato, nessuna restrizione di rete, pull tramite managed identity (AcrPull), build con ACR Tasks |
| Managed identity (user-assigned) | `<prefix>-id` | È l'unica identità con il ruolo *Key Vault Crypto User* sul vault: può solo firmare |
| Key Vault | `<prefix>-kv` | SKU Standard, autorizzazione RBAC, soft-delete di 90 giorni, **purge protection attiva**, **accesso di rete pubblico** |
| Azure SQL server + database | `<prefix>-sql` / `pki-ledger` | Solo autenticazione Entra, TLS 1.2, **regola firewall "Allow Azure services" (0.0.0.0)**, **accesso pubblico**, database Basic (S0 in futuro) |
| Log Analytics + Application Insights | `<prefix>-*` | Piano PerGB2018, retention di 90 giorni, **chiavi condivise** (local auth) usate dal Container Apps environment |
| Container Apps environment + Container App | `<prefix>-app` | **Ingress HTTPS pubblico** sul dominio predefinito: le stazioni di fabbrica chiamano il servizio da internet con token Entra del tenant aziendale |
| Alert + action group | – | Alert sulle emissioni anomale, con notifica email |
| Resource lock | `<prefix>-do-not-delete` | CanNotDelete sull'intero resource group |

Nessun segreto è memorizzato nelle risorse o nei parametri. SQL e Key Vault vengono raggiunti con la managed identity; la pipeline usa la workload identity federation.

**Policy da verificare con attenzione (R4):**
- accesso di rete pubblico su Key Vault e SQL, oppure private endpoint obbligatori;
- regola firewall SQL 0.0.0.0;
- ingress esterno sulla Container App;
- local auth su Log Analytics;
- restrizioni di rete sul registry;
- tag obbligatori, regioni consentite e SKU consentiti;
- policy che impediscono resource lock o assegnazioni di ruolo a livello di resource group.

## Permessi sul resource group PKI

| Chi | Ruolo | Ambito | Durata |
| --- | --- | --- | --- |
| Operatore aziendale del deploy | Owner (oppure Contributor + User Access Administrator) | Resource group PKI | Permanente, oppure tramite PIM |
| Service principal della pipeline Azure DevOps | Owner | Resource group PKI | Permanente |
| Operatore della cerimonia della CA intermedia | Key Vault Crypto Officer + Key Vault Crypto User | Key Vault `<prefix>-kv` | **Temporanea**: rimossa a fine cerimonia |
| Managed identity `<prefix>-id` | Key Vault Crypto User, AcrPull | Key Vault, registry | Creata dal template |
| Gruppo Entra "PKI SQL admins" | Amministratore Entra del SQL server | SQL server | Creato dal template |

Non chiediamo per le identità aziendali alcun ruolo aggiuntivo a livello di sottoscrizione.

## Domande ancora aperte

| # | Domanda | Risposta Reply |
| --- | --- | --- |
| 1 | Il resource group PKI eredita policy, budget o automazioni della sottoscrizione IoT che non sono già coperti da R4 e R9? | |
| 2 | Le risorse IoT e quelle PKI possono stare nella stessa regione? Ci sono vincoli di capacità o quote? | |
| 3 | Chi apre i ticket di supporto Microsoft per le risorse PKI? | |
| 4 | Esiste già un workspace Log Analytics centrale, aziendale o di Reply, dove inoltrare l'Activity Log del resource group PKI? | |

## Costi indicativi

Le risorse sono poche e piccole: SQL Basic, Container Registry Basic, Key Vault Standard, Container Apps a consumo e Log Analytics a volume. La stima approssimativa è di alcune decine di euro al mese, dovute soprattutto a SQL, registry e log. Va confermata con il calcolatore prezzi di Azure nella regione scelta.

## Sequenza

1. Reply esegue R1–R3 e R5(a), poi consegna R4, R6 e R10.
2. Azienda e Reply si accordano su esenzioni delle policy e su accessi privilegiati (R7).
3. L'azienda esegue A1–A3, poi chiede R5(b) fornendo l'Object ID del service principal.
4. L'azienda esegue A4 (deploy).
5. Reply attiva R8 e conferma R9.
6. L'azienda esegue A5 (cerimonie) e, insieme a Reply, A6.
