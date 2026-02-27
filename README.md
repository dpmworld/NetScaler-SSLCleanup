# NetScaler-SSLCleanup

PowerShell GUI tool per identificare e rimuovere i file SSL non utilizzati su Citrix ADC / NetScaler.

---

## Descrizione

Nel tempo, la cartella `/nsconfig/ssl` di un NetScaler tende ad riempirsi di file certificati e chiavi private che non sono più referenziati da alcun oggetto `sslcertkey` configurato. Questi file rimangono sul filesystem anche dopo la rimozione o la sostituzione dei certificati, occupando spazio e rendendo più difficile la gestione.

**NetScaler-SSLCleanup** automatizza l'individuazione di questi file orfani confrontando i file presenti nella cartella SSL con quelli effettivamente in uso, e offre un'interfaccia grafica per selezionarli ed eliminarli in modo sicuro.

---

## Funzionalità

- Connessione al NetScaler tramite indirizzo IP o hostname, con richiesta credenziali tramite `Get-Credential`
- Scansione ricorsiva di `/nsconfig/ssl` e di tutte le sue sottocartelle
- Confronto tra i file fisici presenti e quelli referenziati dagli oggetti `sslcertkey` configurati
- Interfaccia grafica Windows Forms con tre tab:
  - **Certificati configurati** — elenco degli `sslcertkey` con stato e scadenza
  - **File in /nsconfig/ssl** — tutti i file trovati (i non utilizzati evidenziati in rosso)
  - **File non utilizzati** — checklist per la selezione e l'eliminazione
- Esclusione automatica dei file di sistema NetScaler (`ns-root*`, `ns-server*`, `ns-sftrust*`, ecc.)
- Aggiornamento automatico della GUI dopo ogni operazione di eliminazione
- Bypass della validazione TLS per certificati self-signed sull'interfaccia NSIP

---

## Requisiti

| Requisito | Versione minima |
|---|---|
| Windows PowerShell | 5.1 |
| .NET Framework | 4.5+ |
| Sistema operativo | Windows 10/11, Windows Server 2016/2019/2022 |
| NetScaler / Citrix ADC | Qualsiasi versione con NITRO API abilitata |

---

## Utilizzo

```powershell
# Modalità interattiva: IP e credenziali richiesti tramite GUI
.\NetScaler-SSLCleanup.ps1

# Con IP specificato da riga di comando
.\NetScaler-SSLCleanup.ps1 -NetScalerIP 192.168.1.100
```

---

## NITRO API

Lo script utilizza esclusivamente le [Citrix ADC NITRO API](https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release) per tutte le operazioni sul NetScaler. Non è richiesta alcuna dipendenza esterna o modulo aggiuntivo.

| Metodo | Endpoint | Scopo |
|---|---|---|
| `POST` | `/nitro/v1/config/login` | Autenticazione e apertura sessione |
| `GET` | `/nitro/v1/config/sslcertkey` | Lettura certificati configurati |
| `GET` | `/nitro/v1/config/systemfile?args=fileLocation:<path>` | Elenco file e sottocartelle |
| `DELETE` | `/nitro/v1/config/systemfile?args=filename:<f>,filelocation:<path>` | Eliminazione file |
| `POST` | `/nitro/v1/config/logout` | Chiusura sessione |

L'autenticazione avviene tramite `WebSession` (cookie di sessione). Ogni operazione — lettura dati, eliminazione, refresh post-eliminazione — apre e chiude una sessione dedicata.

---

## Disclaimer

Questo script viene fornito "così com'è", senza garanzie di alcun tipo, esplicite o implicite. L'autore non si assume alcuna responsabilità per danni diretti, indiretti, accidentali o consequenziali derivanti dall'uso, dal malfunzionamento o dall'utilizzo improprio di questo script, inclusa la perdita di dati o la compromissione di sistemi.

È responsabilità esclusiva dell'utente verificare il corretto funzionamento dello script nel proprio ambiente prima di eseguirlo in produzione, effettuare backup adeguati dei dati e assicurarsi di disporre delle autorizzazioni necessarie per eseguire le operazioni previste.

**L'uso di questo script implica l'accettazione integrale del presente disclaimer.**

---

## Autore

Francesco Dipietromaria
