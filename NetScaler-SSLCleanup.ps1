<#
.SYNOPSIS
    NetScaler SSL Certificate Cleanup Tool - Identifica e rimuove i file SSL non utilizzati su NetScaler.

.DESCRIPTION
    Questo script si connette a un'istanza Citrix/NetScaler tramite le NITRO API REST,
    estrae l'elenco dei certificati configurati (sslcertkey), recupera l'elenco completo
    dei file presenti nella cartella /nsconfig/ssl tramite l'endpoint systemfile,
    e identifica i file non referenziati da alcun certificato configurato.

    L'utente puo' quindi selezionare i file da eliminare tramite un'interfaccia grafica
    Windows Forms. Lo script supporta la specifica dell'IP come parametro o tramite
    un dialog box interattivo.

    Compatibilita': PowerShell 5.1 (Windows PowerShell)

    Endpoint NITRO API utilizzati:
        GET  /nitro/v1/config/sslcertkey
             Restituisce tutti i certificati configurati con i path di cert e key.

        GET  /nitro/v1/config/systemfile?args=fileLocation:%2Fnsconfig%2Fssl
             Restituisce l'elenco dei file e delle sottocartelle nella cartella SSL.
             Le sottocartelle (filemode=DIRECTORY) vengono esplorate ricorsivamente.

        DELETE /nitro/v1/config/systemfile/<filename>?args=fileLocation:<path>
             Elimina file nella root /nsconfig/ssl.

        POST /rapi/remotefiledir  { params:{action:delete,warning:YES}, remotefiledir:{name:<fullpath>} }
             Elimina file in qualsiasi path (root e sottocartelle). Usato dalla GUI NetScaler.

.PARAMETER NetScalerIP
    Indirizzo IP o hostname del NetScaler. Se non specificato, viene richiesto tramite GUI.

.NOTES
    Gestione certificati TLS:
    La validazione del certificato TLS del management e' disabilitata per impostazione
    predefinita, poiche' i NetScaler utilizzano tipicamente certificati self-signed
    sull'interfaccia NSIP. In PowerShell 5.1 viene installato un ICertificatePolicy
    globale permissivo (NetScalerTrustAll) valido per tutta la sessione PowerShell.

.EXAMPLE
    .\NetScaler-SSLCleanup.ps1

    Avvia in modalita' interattiva: richiede IP e credenziali tramite GUI.

.EXAMPLE
    .\NetScaler-SSLCleanup.ps1 -NetScalerIP 192.168.1.100

    Si connette al NetScaler specificato e chiede le credenziali con Get-Credential.

.NOTES
    Autore      : Francesco Dipietromaria
    Versione    : 4.0.0  (compatibile PowerShell 5.1)
    Requisiti   : Windows PowerShell 5.1, .NET Framework 4.5+
    Testato su  : Windows 10/11, Windows Server 2016/2019/2022
    API         : Citrix/NetScaler NITRO API v1

.NOTES
    DISCLAIMER
    Questo script viene fornito "cosi' com'e'", senza garanzie di alcun tipo, esplicite
    o implicite. L'autore (Francesco Dipietromaria) non si assume alcuna responsabilita'
    per danni diretti, indiretti, accidentali o consequenziali derivanti dall'uso,
    dal mal funzionamento o dall'utilizzo improprio di questo script, inclusa la perdita
    di dati o la compromissione di sistemi.

    E' responsabilita' esclusiva dell'utente verificare il corretto funzionamento dello
    script nel proprio ambiente prima di eseguirlo in produzione, effettuare backup
    adeguati dei dati e assicurarsi di disporre delle autorizzazioni necessarie per
    eseguire le operazioni previste.

    L'uso di questo script implica l'accettazione integrale del presente disclaimer.

.LINK
    https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false, HelpMessage = 'Indirizzo IP o hostname del NetScaler')]
    [string]$NetScalerIP
)

Set-StrictMode -Version 1
# Version 1: blocca variabili non inizializzate ma restituisce $null per
# proprieta' inesistenti sugli oggetti (necessario per oggetti JSON NITRO
# le cui proprieta' variano a seconda del contesto della risposta).
$ErrorActionPreference = 'Stop'

#region ── Assemblies WinForms ──────────────────────────────────────────────────
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
#endregion

#region ── Win32: SendMessage per reset scroll ListBox/CheckedListBox ────────────
# TopIndex in PS 5.1 / ISE non e' affidabile quando la form non e' ancora visibile.
# LB_SETTOPINDEX (0x0197) forza lo scroll a livello Win32, funziona sempre.
if (-not ([System.Management.Automation.PSTypeName]'NativeMethods').Type) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class NativeMethods {
    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr hWnd, int Msg, IntPtr wParam, IntPtr lParam);
    public const int LB_SETTOPINDEX = 0x0197;
}
'@
}
#endregion

#region ── Gestione TLS e certificati self-signed (PS 5.1) ─────────────────────
#
# La validazione del certificato TLS e' disabilitata per default: i NetScaler
# utilizzano tipicamente certificati self-signed sull'interfaccia NSIP.
# In PS 5.1 Invoke-RestMethod non supporta -SkipCertificateCheck, quindi si
# installa un ICertificatePolicy permissivo valido per tutta la sessione.
#
if (-not ([System.Management.Automation.PSTypeName]'NetScalerTrustAll').Type) {
    Add-Type -TypeDefinition @'
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class NetScalerTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(
        ServicePoint srvPoint,
        X509Certificate certificate,
        WebRequest request,
        int certificateProblem) { return true; }
}
'@
}
[System.Net.ServicePointManager]::CertificatePolicy = New-Object NetScalerTrustAll

# Forza TLS 1.2 (richiesto da NetScaler moderni)
[System.Net.ServicePointManager]::SecurityProtocol =
    [System.Net.SecurityProtocolType]::Tls12 -bor
    [System.Net.SecurityProtocolType]::Tls11
#endregion

#region ── Stato sessione (scope script) ────────────────────────────────────────
$script:SessionCookie   = $null
$script:BaseUrl         = $null
$script:LastCredential  = $null
#endregion

#region ── Icona applicazione (Base64) ──────────────────────────────────────────
# L'icona e' incorporata come stringa Base64 per rendere lo script autonomo
# senza dipendenze da file esterni.
$script:AppIconBase64 = @'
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
'@

function Get-AppIcon {
<#
.SYNOPSIS
    Decodifica l'icona Base64 e restituisce un oggetto System.Drawing.Icon.
    In caso di errore restituisce $null (le form useranno l'icona di default).
#>
    try {
        $bytes  = [System.Convert]::FromBase64String($script:AppIconBase64.Trim())
        $stream = New-Object System.IO.MemoryStream(,$bytes)
        return  New-Object System.Drawing.Icon($stream)
    }
    catch {
        Write-Verbose "Impossibile caricare l'icona personalizzata: $_"
        return $null
    }
}

# Inizializzazione a scope script: visibile in tutte le funzioni senza parametri.
# Viene eseguita una volta sola al caricamento dello script.
$script:AppIcon = Get-AppIcon
#endregion

#region ── Pattern di esclusione ────────────────────────────────────────────────
# File nella cartella /nsconfig/ssl che NON devono mai comparire nell'elenco dei
# file "non utilizzati", indipendentemente dal fatto che siano referenziati o meno
# da un sslcertkey. Usare wildcards standard PowerShell (-like).
# I pattern sono case-insensitive.
#
# Aggiungere qui eventuali ulteriori pattern specifici dell'ambiente.
#
$script:ExcludePatterns = @(
    'ns-root*',        # Certificato root CA di default NetScaler
    'ns-server*',      # Certificato server di default NetScaler
    'ns-sftrust*',     # Certificati StoreFront trust
    'ns-cockpit*',     # Certificati Cockpit/ADM
    'default_ca*',     # CA di default generica
    'ns_default*'      # Altri file di default con prefisso ns_default
)
#endregion

# ═══════════════════════════════════════════════════════════════════════════════
#  FUNZIONI DI SUPPORTO
# ═══════════════════════════════════════════════════════════════════════════════

#region ── GUI: Dialog inserimento IP ───────────────────────────────────────────
function Show-InputDialog {
<#
.SYNOPSIS
    Mostra un dialog box WinForms per l'inserimento dell'IP/hostname del NetScaler.
.OUTPUTS
    [string] L'indirizzo inserito, oppure $null se l'utente annulla.
#>
    param(
        [string]$Title   = 'NetScaler SSL Cleanup',
        [string]$Prompt  = "Inserisci l'indirizzo IP o hostname del NetScaler:",
        [string]$Default = ''
    )

    $form                   = New-Object System.Windows.Forms.Form
    $form.Text              = $Title
    $form.Size              = New-Object System.Drawing.Size(440, 185)
    $form.StartPosition     = 'CenterScreen'
    $form.FormBorderStyle   = 'FixedDialog'
    $form.MaximizeBox       = $false
    $form.MinimizeBox       = $false
    if ($null -ne $script:AppIcon) { $form.Icon = $script:AppIcon }

    $lbl                    = New-Object System.Windows.Forms.Label
    $lbl.Text               = $Prompt
    $lbl.Location           = New-Object System.Drawing.Point(12, 15)
    $lbl.Size               = New-Object System.Drawing.Size(405, 20)
    $lbl.Font               = New-Object System.Drawing.Font('Segoe UI', 9)

    $txt                    = New-Object System.Windows.Forms.TextBox
    $txt.Text               = $Default
    $txt.Location           = New-Object System.Drawing.Point(12, 42)
    $txt.Size               = New-Object System.Drawing.Size(405, 22)
    $txt.Font               = New-Object System.Drawing.Font('Consolas', 10)

    $btnOK                  = New-Object System.Windows.Forms.Button
    $btnOK.Text             = 'Connetti'
    $btnOK.Location         = New-Object System.Drawing.Point(230, 92)
    $btnOK.Size             = New-Object System.Drawing.Size(90, 30)
    $btnOK.DialogResult     = [System.Windows.Forms.DialogResult]::OK
    $form.AcceptButton      = $btnOK

    $btnCancel              = New-Object System.Windows.Forms.Button
    $btnCancel.Text         = 'Annulla'
    $btnCancel.Location     = New-Object System.Drawing.Point(328, 92)
    $btnCancel.Size         = New-Object System.Drawing.Size(90, 30)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.CancelButton      = $btnCancel

    $form.Controls.AddRange(@($lbl, $txt, $btnOK, $btnCancel))
    $result = $form.ShowDialog()
    $form.Dispose()

    if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
        return $txt.Text.Trim()
    }
    return $null
}
#endregion

#region ── GUI: Splash/progress form ────────────────────────────────────────────
function Show-SplashForm {
<#
.SYNOPSIS
    Crea e mostra una form di attesa con progress bar indeterminata (marquee).
.OUTPUTS
    [System.Windows.Forms.Form] La form visualizzata (da aggiornare e chiudere dal chiamante).
#>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $splash                      = New-Object System.Windows.Forms.Form
    $splash.Text                 = 'NetScaler SSL Cleanup - Caricamento...'
    $splash.Size                 = New-Object System.Drawing.Size(440, 140)
    $splash.StartPosition        = 'CenterScreen'
    $splash.FormBorderStyle      = 'FixedDialog'
    $splash.ControlBox           = $false
    $splash.TopMost              = $true
    if ($null -ne $script:AppIcon) { $splash.Icon = $script:AppIcon }

    $lbl                         = New-Object System.Windows.Forms.Label
    $lbl.Name                    = 'StatusLabel'
    $lbl.Text                    = $Message
    $lbl.Location                = New-Object System.Drawing.Point(12, 20)
    $lbl.Size                    = New-Object System.Drawing.Size(408, 22)
    $lbl.Font                    = New-Object System.Drawing.Font('Segoe UI', 9)

    $bar                         = New-Object System.Windows.Forms.ProgressBar
    $bar.Style                   = 'Marquee'
    $bar.MarqueeAnimationSpeed   = 25
    $bar.Location                = New-Object System.Drawing.Point(12, 55)
    $bar.Size                    = New-Object System.Drawing.Size(408, 22)

    $splash.Controls.AddRange(@($lbl, $bar))
    $splash.Show()
    $splash.Refresh()
    return $splash
}
#endregion

#region ── NITRO API: Richiesta generica ────────────────────────────────────────
function Invoke-NitroRequest {
<#
.SYNOPSIS
    Esegue una chiamata HTTP alle NITRO API del NetScaler.
.DESCRIPTION
    Gestisce autenticazione tramite sessione cookie, serializzazione JSON del body,
    e restituisce il body della risposta deserializzato. In caso di errore HTTP
    estrae il messaggio di errore NITRO dalla risposta.
.PARAMETER Uri
    URI completo dell'endpoint NITRO.
.PARAMETER Method
    Metodo HTTP: GET, POST, PUT, DELETE. Default: GET.
.PARAMETER Body
    Hashtable da serializzare come JSON e inviare come body della richiesta.
.OUTPUTS
    [object] Oggetto PowerShell deserializzato dalla risposta JSON.
#>
    param(
        [Parameter(Mandatory = $true)]  [string]    $Uri,
        [Parameter(Mandatory = $false)] [string]    $Method  = 'GET',
        [Parameter(Mandatory = $false)] [hashtable] $Body    = $null
    )

    $headers = @{
        'Content-Type' = 'application/json'
        'Accept'       = 'application/json'
    }

    $jsonBody = if ($null -ne $Body) { $Body | ConvertTo-Json -Depth 10 -Compress } else { $null }

    # Usa Invoke-WebRequest per avere pieno controllo sulla risposta:
    # gestisce body vuoti (DELETE 200/204) senza eccezioni spurie.
    try {
        $webResp = Invoke-WebRequest -Uri $Uri -Method $Method -Headers $headers `
                       -Body $jsonBody -WebSession $script:SessionCookie `
                       -UseBasicParsing -ErrorAction Stop
        $respBody = $webResp.Content

        # Body vuoto o whitespace: risposta normale per DELETE riuscita
        if ([string]::IsNullOrWhiteSpace($respBody)) { return $null }

        # Tenta il parse JSON
        try {
            $parsed = $respBody | ConvertFrom-Json
            # Controlla severity ERROR nel payload NITRO
            if ($null -ne $parsed -and $parsed.severity -eq 'ERROR') {

                # errorcode 599 = "No such resource": cartella vuota o inesistente.
                # Non e' un errore bloccante durante la scansione ricorsiva:
                # restituiamo $null cosi' il chiamante puo' gestirlo silenziosamente.
                if ([int]$parsed.errorcode -eq 599) { return $null }

                $nitroMsg = if ($null -ne $parsed.message) { [string]$parsed.message } else { $respBody }
                throw "Errore NITRO: $nitroMsg"
            }
            return $parsed
        }
        catch [System.ArgumentException] {
            # Risposta non-JSON con HTTP 2xx: successo
            return $null
        }
    }
    catch [System.Net.WebException] {
        $httpResponse = $_.Exception.Response
        if ($null -ne $httpResponse) {
            $statusCode = [int]$httpResponse.StatusCode
            $stream     = $httpResponse.GetResponseStream()
            $reader     = New-Object System.IO.StreamReader($stream)
            $errBody    = $reader.ReadToEnd()
            $reader.Close(); $stream.Close()
            try {
                $errObj   = $errBody | ConvertFrom-Json
                $nitroMsg = if ($null -ne $errObj.message) { [string]$errObj.message } else { $errBody }
                throw "Errore NITRO (HTTP $statusCode): $nitroMsg"
            }
            catch [System.ArgumentException] {
                throw "Errore HTTP $statusCode`: $errBody"
            }
        }
        else {
            throw "Errore di rete: $($_.Exception.Message)"
        }
    }
}
#endregion

#region ── NITRO: Login ─────────────────────────────────────────────────────────
function Connect-NetScaler {
<#
.SYNOPSIS
    Esegue il login al NetScaler tramite NITRO API e salva la sessione nello scope script.
.PARAMETER IP
    Indirizzo IP o hostname del NetScaler.
.PARAMETER Credential
    Credenziali PSCredential per l'accesso.
.OUTPUTS
    [Microsoft.PowerShell.Commands.WebRequestSession] oggetto sessione con i cookie.
#>
    param(
        [Parameter(Mandatory = $true)] [string]                                      $IP,
        [Parameter(Mandatory = $true)] [System.Management.Automation.PSCredential]  $Credential
    )

    $script:BaseUrl = "https://$IP"
    $loginUrl       = "$script:BaseUrl/nitro/v1/config/login"

    $body = @{
        login = @{
            username = $Credential.UserName
            password = $Credential.GetNetworkCredential().Password
            timeout  = 900
        }
    } | ConvertTo-Json -Depth 5 -Compress

    $headers = @{
        "Content-Type" = "application/json"
    }

    try {
        $response = Invoke-RestMethod -Uri $loginUrl -Method Post -Body $body `
                        -Headers $headers -SessionVariable webSession `
                        -UseBasicParsing

        if ($response.severity -eq 'ERROR') {
            $msg = if ($null -ne $response.message) { $response.message } else { 'Credenziali non valide o accesso negato' }
            throw "Login rifiutato dal NetScaler: $msg"
        }

        $script:SessionCookie = $webSession
        Write-Verbose "Login eseguito con successo su $IP come '$($Credential.UserName)'."
        return $webSession
    }
    catch [System.Net.WebException] {
        $statusCode = [int]$_.Exception.Response.StatusCode
        throw ("Impossibile connettersi al NetScaler '$IP' (HTTP $statusCode). " +
               "Verificare: indirizzo IP, raggiungibilita' di rete, credenziali e " +
               "che il management HTTPS sia abilitato.")
    }
}
#endregion

#region ── NITRO: Logout ────────────────────────────────────────────────────────
function Disconnect-NetScaler {
<#
.SYNOPSIS
    Esegue il logout dal NetScaler. Non genera errori bloccanti se fallisce.
#>
    if ($null -eq $script:SessionCookie) { return }
    try {
        $logoutUri  = "$script:BaseUrl/nitro/v1/config/logout"
        $logoutBody = @{ logout = @{} }
        Invoke-NitroRequest -Uri $logoutUri -Method 'POST' -Body $logoutBody | Out-Null
        Write-Verbose 'Logout eseguito.'
    }
    catch {
        Write-Warning "Logout non riuscito (la sessione potrebbe essere gia' scaduta): $_"
    }
    finally {
        $script:SessionCookie  = $null
    }
}
#endregion

#region ── NITRO: Recupero certificati ─────────────────────────────────────────
function Get-SSLCertKeys {
<#
.SYNOPSIS
    Recupera l'elenco dei certificati SSL configurati sul NetScaler (sslcertkey).
.DESCRIPTION
    Chiama GET /nitro/v1/config/sslcertkey e restituisce un array di PSCustomObject
    con nome, file certificato, file chiave, stato e giorni alla scadenza.
.OUTPUTS
    [object[]] Array di PSCustomObject con le proprieta' del certificato.
#>
    $uri      = "$script:BaseUrl/nitro/v1/config/sslcertkey"
    $response = Invoke-NitroRequest -Uri $uri

    $list = New-Object System.Collections.ArrayList

    if ($null -ne $response -and $null -ne $response.sslcertkey) {
        foreach ($ck in $response.sslcertkey) {
            # Le proprieta' cert e key potrebbero essere assenti sull'oggetto
            # (es. certificati CA-only senza chiave privata associata):
            # si usa Get-Member per verificarne l'esistenza prima di accedervi.
            $certValue = if (($ck | Get-Member -Name 'cert'  -MemberType NoteProperty) -and $ck.cert)  { $ck.cert  } else { $null }
            $keyValue  = if (($ck | Get-Member -Name 'key'   -MemberType NoteProperty) -and $ck.key)   { $ck.key   } else { $null }

            # Estrae solo il nome file (basename) dal path completo
            $certFile = if ($certValue) { Split-Path -Path $certValue -Leaf } else { $null }
            $keyFile  = if ($keyValue)  { Split-Path -Path $keyValue  -Leaf } else { $null }

            # Valori di display con fallback leggibili
            $certFileDisplay = if ($certFile) { $certFile } else { '(nessuno)' }
            $keyFileDisplay  = if ($keyFile)  { $keyFile  } else { '(solo certificato / CA)' }

            $statusValue = if ($ck | Get-Member -Name 'status'           -MemberType NoteProperty) { $ck.status           } else { $null }
            $daysValue   = if ($ck | Get-Member -Name 'daystoexpiration' -MemberType NoteProperty) { $ck.daystoexpiration } else { $null }
            $subjValue   = if ($ck | Get-Member -Name 'subject'          -MemberType NoteProperty) { $ck.subject          } else { $null }

            $statusDisplay = if ($statusValue) { $statusValue          } else { '' }
            $daysDisplay   = if ($null -ne $daysValue) { [string]$daysValue } else { '' }
            $subjectDisplay = if ($subjValue)  { $subjValue            } else { '' }

            [void]$list.Add([PSCustomObject]@{
                Name             = $ck.certkey
                CertFile         = $certFile
                KeyFile          = $keyFile
                CertFileDisplay  = $certFileDisplay
                KeyFileDisplay   = $keyFileDisplay
                Status           = $statusDisplay
                DaysToExpiry     = $daysDisplay
                Subject          = $subjectDisplay
            })
        }
    }

    return $list.ToArray()
}
#endregion

#region ── NITRO: Recupero file nella cartella SSL (ricorsivo) ──────────────────
function Get-SSLFolderFilesFromPath {
<#
.SYNOPSIS
    Elenca file e sottocartelle in un singolo path tramite NITRO API systemfile.
.DESCRIPTION
    Funzione interna chiamata da Get-SSLFolderFiles. Chiama l'endpoint systemfile
    per il path indicato e popola la lista passata per riferimento distinguendo
    file (aggiunti alla lista) e directory (accodate per ricorsione).
.PARAMETER FolderPath
    Path assoluto della cartella da esplorare (es. /nsconfig/ssl/subdir).
.PARAMETER RootPath
    Path radice originale (/nsconfig/ssl) usato per calcolare il DisplayPath relativo.
.PARAMETER ResultList
    ArrayList da popolare con PSCustomObject { DisplayPath; FileName; FileLocation }.
.PARAMETER Depth
    Profondita' corrente di ricorsione (protezione anti-loop, max 10).
#>
    param(
        [Parameter(Mandatory = $true)]  [string] $FolderPath,
        [Parameter(Mandatory = $true)]  [string] $RootPath,
        [Parameter(Mandatory = $true)]           $ResultList,
        [Parameter(Mandatory = $false)] [int]    $Depth = 0
    )

    if ($Depth -gt 10) {
        Write-Warning "Profondita' massima di ricorsione raggiunta per il path: $FolderPath"
        return
    }

    $encodedPath = [Uri]::EscapeDataString($FolderPath)
    $uri         = "$script:BaseUrl/nitro/v1/config/systemfile?args=fileLocation:$encodedPath"

    try {
        $response = Invoke-NitroRequest -Uri $uri
    }
    catch {
        $errMsg = $_.Exception.Message
        # NITRO restituisce errore 599 ("No such resource") per cartelle vuote o
        # inesistenti: e' un caso normale, non un errore bloccante.
        if ($errMsg -match '599|No such resource|not found' -or
            $errMsg -match 'Errore NITRO') {
            Write-Verbose "Cartella vuota o non accessibile '$FolderPath': ignorata."
            return
        }
        Write-Warning "Impossibile leggere la cartella '$FolderPath': $errMsg"
        return
    }

    # Risposta senza campo systemfile = cartella vuota (HTTP 200 con body minimale)
    if ($null -eq $response -or $null -eq $response.systemfile) { return }

    $subDirs = New-Object System.Collections.ArrayList

    foreach ($f in $response.systemfile) {
        if (-not $f.filename) { continue }

        # Determina se e' una directory controllando il campo filemode
        $isDir = $false
        if ($f | Get-Member -Name 'filemode' -MemberType NoteProperty) {
            # filemode e' un array di stringhe: controlla se contiene 'DIRECTORY'
            if ($f.filemode -contains 'DIRECTORY') {
                $isDir = $true
            }
        }

        if ($isDir) {
            # Accoda la sottocartella per la ricorsione
            [void]$subDirs.Add("$FolderPath/$($f.filename)")
        }
        else {
            # Calcola il path relativo rispetto alla root per la visualizzazione
            $displayPath = if ($FolderPath -eq $RootPath) {
                $f.filename
            }
            else {
                # Rimuove il prefisso della root e il / iniziale
                $relative = $FolderPath.Substring($RootPath.Length).TrimStart('/')
                "$relative/$($f.filename)"
            }

            [void]$ResultList.Add([PSCustomObject]@{
                DisplayPath  = $displayPath      # Percorso relativo per la visualizzazione
                FileName     = $f.filename       # Solo il basename (per l'eliminazione NITRO)
                FileLocation = $FolderPath       # Path assoluto cartella (per l'eliminazione NITRO)
            })
        }
    }

    # Ricorsione sulle sottocartelle trovate
    foreach ($sub in $subDirs) {
        Get-SSLFolderFilesFromPath `
            -FolderPath $sub `
            -RootPath   $RootPath `
            -ResultList $ResultList `
            -Depth      ($Depth + 1)
    }
}

function Get-SSLFolderFiles {
<#
.SYNOPSIS
    Recupera ricorsivamente tutti i file presenti in /nsconfig/ssl e nelle sue sottocartelle.
.DESCRIPTION
    Esplora /nsconfig/ssl tramite NITRO API systemfile. Quando incontra una voce con
    filemode = DIRECTORY la esplora ricorsivamente (fino a 10 livelli di profondita').
    Restituisce un array di PSCustomObject con:
        DisplayPath  - percorso relativo rispetto a /nsconfig/ssl (es. "subdir/cert.pem")
        FileName     - solo il basename del file (es. "cert.pem")
        FileLocation - path assoluto della cartella contenente il file (es. "/nsconfig/ssl/subdir")
.OUTPUTS
    [object[]] Array di PSCustomObject.
#>
    $rootPath = '/nsconfig/ssl'
    $list     = New-Object System.Collections.ArrayList

    Get-SSLFolderFilesFromPath `
        -FolderPath $rootPath `
        -RootPath   $rootPath `
        -ResultList $list `
        -Depth      0

    return $list.ToArray()
}
#endregion

#region ── NITRO: Eliminazione file ────────────────────────────────────────────
function Remove-SSLFile {
<#
.SYNOPSIS
    Elimina un file da /nsconfig/ssl o da una sua sottocartella tramite NITRO API.
.DESCRIPTION
    Usa DELETE /nitro/v1/config/systemfile con args filename e filelocation separati
    da virgola.

    URI formato:
        DELETE /nitro/v1/config/systemfile?args=filename:<file>,filelocation:<path>
#>
    param(
        [Parameter(Mandatory = $true)]  [string] $FileName,
        [Parameter(Mandatory = $false)] [string] $FileLocation = '/nsconfig/ssl'
    )

    $encodedFile     = [Uri]::EscapeDataString($FileName)
    $encodedLocation = [Uri]::EscapeDataString($FileLocation)
    $uri             = $script:BaseUrl + '/nitro/v1/config/systemfile?args=filename:' +
                       $encodedFile + ',filelocation:' + $encodedLocation

    Write-Verbose "DELETE systemfile: $FileName da $FileLocation"
    Write-Verbose "URI: $uri"

    # Invoke-NitroRequest gestisce gia' la sessione e gli header standard
    Invoke-NitroRequest -Uri $uri -Method 'DELETE' | Out-Null
}
#endregion

#region ── Analisi: File non utilizzati ─────────────────────────────────────────
function Get-UnusedFiles {
<#
.SYNOPSIS
    Confronta i file fisici in /nsconfig/ssl con quelli referenziati dai certificati.
.DESCRIPTION
    Costruisce un HashSet dei basename in uso (cert + key di ogni sslcertkey),
    poi restituisce i file fisici il cui FileName non e' presente nell'HashSet.
    Esclude automaticamente i file che corrispondono ai pattern definiti in
    $script:ExcludePatterns (file di default NetScaler: ns-root*, ns-server*, ecc.).
    Il confronto e' case-insensitive (OrdinalIgnoreCase).
.PARAMETER CertKeys
    Array di PSCustomObject restituito da Get-SSLCertKeys.
.PARAMETER AllFiles
    Array di PSCustomObject restituito da Get-SSLFolderFiles
    (con proprieta' DisplayPath, FileName, FileLocation).
.OUTPUTS
    [object[]] Array di PSCustomObject (stesso formato di AllFiles) non utilizzati.
#>
    param(
        [Parameter(Mandatory = $true)] $CertKeys,
        [Parameter(Mandatory = $true)] $AllFiles
    )

    # HashSet case-insensitive dei basename referenziati da certificati configurati
    $usedFiles = New-Object 'System.Collections.Generic.HashSet[string]' `
        -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($ck in $CertKeys) {
        if ($null -ne $ck.CertFile) { [void]$usedFiles.Add($ck.CertFile) }
        if ($null -ne $ck.KeyFile)  { [void]$usedFiles.Add($ck.KeyFile)  }
    }

    $unused = New-Object System.Collections.ArrayList
    foreach ($fileObj in $AllFiles) {

        # Salta i file gia' in uso da un certificato (confronto sul basename)
        if ($usedFiles.Contains($fileObj.FileName)) { continue }

        # Salta i file che corrispondono a uno dei pattern di esclusione (solo basename)
        $excluded = $false
        foreach ($pattern in $script:ExcludePatterns) {
            if ($fileObj.FileName -ilike $pattern) {
                $excluded = $true
                Write-Verbose "File escluso per pattern '$pattern': $($fileObj.DisplayPath)"
                break
            }
        }
        if ($excluded) { continue }

        [void]$unused.Add($fileObj)
    }

    return $unused.ToArray()
}
#endregion

# ═══════════════════════════════════════════════════════════════════════════════
#  GUI PRINCIPALE
# ═══════════════════════════════════════════════════════════════════════════════

#region ── Finestra principale ──────────────────────────────────────────────────
function Show-MainWindow {
<#
.SYNOPSIS
    Mostra la finestra principale con i risultati e le opzioni di eliminazione.
.PARAMETER NSAddress
    Indirizzo del NetScaler (usato nel titolo e nei messaggi).
.PARAMETER CertKeys
    Array di PSCustomObject dei certificati configurati.
.PARAMETER AllFiles
    Array di nomi file fisici in /nsconfig/ssl.
.PARAMETER UnusedFiles
    Array di nomi file non utilizzati.
#>
    param(
        [Parameter(Mandatory = $true)] [string]   $NSAddress,
        [Parameter(Mandatory = $true)]            $CertKeys,
        [Parameter(Mandatory = $true)]            $AllFiles,
        [Parameter(Mandatory = $true)]            $UnusedFiles
    )

    # ── Form principale ────────────────────────────────────────────────────────
    $form                 = New-Object System.Windows.Forms.Form
    $form.Text            = "NetScaler SSL Cleanup  -  $NSAddress"
    $form.Size            = New-Object System.Drawing.Size(1010, 720)
    $form.StartPosition   = 'CenterScreen'
    $form.MinimumSize     = New-Object System.Drawing.Size(820, 580)
    if ($null -ne $script:AppIcon) { $form.Icon = $script:AppIcon }

    # ── TabControl ────────────────────────────────────────────────────────────
    $tabs      = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabs.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    # ══════════════════════════════════════════════════════════════════════════
    # TAB 1 - Certificati configurati
    # ══════════════════════════════════════════════════════════════════════════
    $tabCerts         = New-Object System.Windows.Forms.TabPage
    $tabCerts.Text    = "Certificati configurati ($($CertKeys.Count))"
    $tabCerts.Padding = New-Object System.Windows.Forms.Padding(5)

    $dgv = New-Object System.Windows.Forms.DataGridView
    $dgv.Dock                          = 'Fill'
    $dgv.ReadOnly                      = $true
    $dgv.AllowUserToAddRows            = $false
    $dgv.AllowUserToDeleteRows         = $false
    $dgv.SelectionMode                 = 'FullRowSelect'
    $dgv.MultiSelect                   = $false
    $dgv.AutoSizeColumnsMode           = 'AllCells'
    $dgv.ColumnHeadersHeightSizeMode   = 'AutoSize'
    $dgv.RowHeadersVisible             = $false
    $dgv.BackgroundColor               = [System.Drawing.Color]::White
    $dgv.BorderStyle                   = 'FixedSingle'
    $dgv.GridColor                     = [System.Drawing.Color]::LightGray
    $dgv.AlternatingRowsDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(245, 245, 255)

    # Popola la DataGridView tramite DataTable
    $dt = New-Object System.Data.DataTable
    foreach ($col in @('Nome Certificato', 'File Certificato', 'File Chiave', 'Stato', 'Scadenza (gg)', 'Subject')) {
        [void]$dt.Columns.Add($col, [string])
    }
    foreach ($ck in $CertKeys) {
        [void]$dt.Rows.Add(
            $ck.Name,
            $ck.CertFileDisplay,
            $ck.KeyFileDisplay,
            $ck.Status,
            $ck.DaysToExpiry,
            $ck.Subject
        )
    }
    $dgv.DataSource = $dt

    # Colora in rosso grassetto le righe con scadenza < 30 giorni
    $dgv.Add_CellFormatting({
        param($sender, $e)
        if ($e.ColumnIndex -eq 4 -and $null -ne $e.Value -and $e.Value -ne '') {
            $days = 0
            if ([int]::TryParse($e.Value.ToString(), [ref]$days) -and $days -lt 30) {
                $e.CellStyle.ForeColor = [System.Drawing.Color]::Firebrick
                $e.CellStyle.Font      = New-Object System.Drawing.Font(
                    $dgv.DefaultCellStyle.Font, [System.Drawing.FontStyle]::Bold)
            }
        }
    })

    $tabCerts.Controls.Add($dgv)

    # ══════════════════════════════════════════════════════════════════════════
    # TAB 2 - Tutti i file nella cartella SSL (con legenda colori)
    # ══════════════════════════════════════════════════════════════════════════
    $tabFiles         = New-Object System.Windows.Forms.TabPage
    $tabFiles.Text    = "File in /nsconfig/ssl ($($AllFiles.Count))"
    $tabFiles.Padding = New-Object System.Windows.Forms.Padding(5)

    # HashSet per lookup rapido O(1) nel DrawItem (indicizzato su DisplayPath)
    $unusedSet = New-Object 'System.Collections.Generic.HashSet[string]' `
        -ArgumentList ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($uf in $UnusedFiles) { [void]$unusedSet.Add($uf.DisplayPath) }

    $lstFiles          = New-Object System.Windows.Forms.ListBox
    $lstFiles.Dock     = 'Fill'
    $lstFiles.Font     = New-Object System.Drawing.Font('Consolas', 9)
    $lstFiles.DrawMode   = 'OwnerDrawFixed'
    $lstFiles.ItemHeight = 18   # Altezza esplicita: evita Bounds troppo piccoli in ISE/PS5.1
    # Ordina per DisplayPath (include il prefisso della sottocartella se presente)
    foreach ($f in ($AllFiles | Sort-Object -Property { $_.DisplayPath.ToLower() })) {
        [void]$lstFiles.Items.Add($f.DisplayPath)
    }

    $lstFiles.Add_DrawItem({
        param($sender, $e)
        if ($e.Index -lt 0) { return }
        $e.DrawBackground()
        $fileName = $sender.Items[$e.Index].ToString()
        $isUnused = $unusedSet.Contains($fileName)
        $fgColor  = if ($isUnused) {
            [System.Drawing.Color]::FromArgb(180, 0, 0)
        } else {
            [System.Drawing.Color]::FromArgb(0, 120, 0)
        }
        $brush = New-Object System.Drawing.SolidBrush($fgColor)
        # RectangleF esplicito: evita errori di conversione implicita da Rectangle
        # che si verificano in PS 5.1/ISE con certi overload di DrawString
        $rectF = New-Object System.Drawing.RectangleF(
            [float]($e.Bounds.X + 2),
            [float]$e.Bounds.Y,
            [float]($e.Bounds.Width - 2),
            [float]$e.Bounds.Height
        )
        $sf               = New-Object System.Drawing.StringFormat
        $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
        $e.Graphics.DrawString($fileName, $e.Font, $brush, $rectF, $sf)
        $sf.Dispose()
        $brush.Dispose()
        $e.DrawFocusRectangle()
    })

    $pnlLegend        = New-Object System.Windows.Forms.Panel
    $pnlLegend.Dock   = 'Bottom'
    $pnlLegend.Height = 26

    $lblLegend            = New-Object System.Windows.Forms.Label
    $lblLegend.Text       = '  Verde = file in uso da un certificato    |    Rosso = file NON utilizzato da alcun certificato'
    $lblLegend.Dock       = 'Fill'
    $lblLegend.ForeColor  = [System.Drawing.Color]::DimGray
    $lblLegend.Font       = New-Object System.Drawing.Font('Segoe UI', 8)
    $lblLegend.TextAlign  = [System.Drawing.ContentAlignment]::MiddleLeft
    $pnlLegend.Controls.Add($lblLegend)

    $tabFiles.Controls.AddRange(@($lstFiles, $pnlLegend))

    # ══════════════════════════════════════════════════════════════════════════
    # TAB 3 - File non utilizzati + selezione ed eliminazione
    # ══════════════════════════════════════════════════════════════════════════
    $tabUnused      = New-Object System.Windows.Forms.TabPage
    $tabUnused.Text = "! File non utilizzati ($($UnusedFiles.Count))"

    if ($UnusedFiles.Count -eq 0) {
        # Nessun file da eliminare
        $lblOk           = New-Object System.Windows.Forms.Label
        $lblOk.Text      = 'Nessun file non utilizzato trovato. La cartella /nsconfig/ssl e'' pulita!'
        $lblOk.Dock      = 'Fill'
        $lblOk.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
        $lblOk.Font      = New-Object System.Drawing.Font('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
        $lblOk.ForeColor = [System.Drawing.Color]::DarkGreen
        $tabUnused.Controls.Add($lblOk)
    }
    else {
        # Panel contenitore per gestire il resize
        # Layout TAB 3:
        #   pnlUnused (Dock=Fill)
        #     pnlTop    (Dock=Top)    -> etichetta informativa
        #     pnlButtons(Dock=Bottom) -> pulsanti Seleziona/Elimina
        #     clb       (Dock=Fill)   -> CheckedListBox occupa lo spazio rimanente
        #
        # IMPORTANTE: i controlli Docked devono essere aggiunti al pannello
        # nell'ordine: Bottom prima, Top dopo, Fill per ultimo.
        # In questo modo il layout manager li dispone correttamente.

        $pnlUnused      = New-Object System.Windows.Forms.Panel
        $pnlUnused.Dock = 'Fill'

        # Pannello etichetta in cima
        $pnlTop          = New-Object System.Windows.Forms.Panel
        $pnlTop.Dock     = 'Top'
        $pnlTop.Height   = 36
        $pnlTop.Padding  = New-Object System.Windows.Forms.Padding(6, 8, 6, 4)

        $lblInfo           = New-Object System.Windows.Forms.Label
        $lblInfo.Text      = 'Seleziona i file da eliminare definitivamente da /nsconfig/ssl:'
        $lblInfo.Dock      = 'Fill'
        $lblInfo.Font      = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
        $pnlTop.Controls.Add($lblInfo)

        # CheckedListBox con i file non utilizzati (Dock=Fill: occupa tutto lo spazio centrale)
        $clb              = New-Object System.Windows.Forms.CheckedListBox
        $clb.Dock         = 'Fill'
        $clb.Font         = New-Object System.Drawing.Font('Consolas', 9)
        $clb.CheckOnClick = $true

        # Ordina per DisplayPath e aggiungi alla CLB
        foreach ($f in ($UnusedFiles | Sort-Object -Property { $_.DisplayPath.ToLower() })) {
            [void]$clb.Items.Add($f.DisplayPath, $false)
        }
        # Pannello pulsanti in fondo
        $pnlButtons        = New-Object System.Windows.Forms.Panel
        $pnlButtons.Dock   = 'Bottom'
        $pnlButtons.Height = 50

        $btnSelAll          = New-Object System.Windows.Forms.Button
        $btnSelAll.Text     = 'Seleziona tutti'
        $btnSelAll.Location = New-Object System.Drawing.Point(6, 10)
        $btnSelAll.Size     = New-Object System.Drawing.Size(130, 30)

        $btnDesAll          = New-Object System.Windows.Forms.Button
        $btnDesAll.Text     = 'Deseleziona tutti'
        $btnDesAll.Location = New-Object System.Drawing.Point(144, 10)
        $btnDesAll.Size     = New-Object System.Drawing.Size(130, 30)

        $btnDelete              = New-Object System.Windows.Forms.Button
        $btnDelete.Text         = 'Elimina selezionati'
        $btnDelete.Location     = New-Object System.Drawing.Point(292, 10)
        $btnDelete.Size         = New-Object System.Drawing.Size(150, 30)
        $btnDelete.BackColor    = [System.Drawing.Color]::FromArgb(192, 48, 48)
        $btnDelete.ForeColor    = [System.Drawing.Color]::White
        $btnDelete.FlatStyle    = 'Flat'
        $btnDelete.Font         = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

        # ── Handler: Seleziona tutti ──────────────────────────────────────────
        $btnSelAll.Add_Click({
            for ($i = 0; $i -lt $clb.Items.Count; $i++) {
                $clb.SetItemChecked($i, $true)
            }
        })

        # ── Handler: Deseleziona tutti ────────────────────────────────────────
        $btnDesAll.Add_Click({
            for ($i = 0; $i -lt $clb.Items.Count; $i++) {
                $clb.SetItemChecked($i, $false)
            }
        })

        # Lookup map DisplayPath -> PSCustomObject per recuperare FileName/FileLocation nel click handler
        $unusedFileMap = @{}
        foreach ($uf in $UnusedFiles) { $unusedFileMap[$uf.DisplayPath] = $uf }

        # ── Handler: Elimina selezionati ──────────────────────────────────────
        $btnDelete.Add_Click({

            # Raccoglie i DisplayPath dei file spuntati
            $toDelete = New-Object System.Collections.ArrayList
            for ($i = 0; $i -lt $clb.Items.Count; $i++) {
                if ($clb.GetItemChecked($i)) {
                    [void]$toDelete.Add($clb.Items[$i].ToString())
                }
            }

            if ($toDelete.Count -eq 0) {
                [System.Windows.Forms.MessageBox]::Show(
                    'Nessun file selezionato. Spunta almeno un file prima di procedere.',
                    'Nessuna selezione',
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Information
                ) | Out-Null
                return
            }

            # Chiede conferma mostrando l'elenco completo
            $fileList   = $toDelete -join "`n"
            $confirmMsg = ("Stai per eliminare $($toDelete.Count) file da /nsconfig/ssl" +
                           " sul NetScaler '$NSAddress'.`n`n" +
                           "File che verranno eliminati:`n$fileList`n`n" +
                           "L'operazione e' IRREVERSIBILE. Procedere?")

            $confirm = [System.Windows.Forms.MessageBox]::Show(
                $confirmMsg,
                'Conferma eliminazione',
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button2
            )
            if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

            # Progress form durante l'eliminazione
            $progForm                    = New-Object System.Windows.Forms.Form
            $progForm.Text               = 'Eliminazione in corso...'
            $progForm.Size               = New-Object System.Drawing.Size(420, 130)
            $progForm.StartPosition      = 'CenterScreen'
            $progForm.FormBorderStyle    = 'FixedDialog'
            $progForm.ControlBox         = $false
            $progForm.TopMost            = $true
            if ($null -ne $script:AppIcon) { $progForm.Icon = $script:AppIcon }

            $progLbl          = New-Object System.Windows.Forms.Label
            $progLbl.Location = New-Object System.Drawing.Point(12, 15)
            $progLbl.Size     = New-Object System.Drawing.Size(390, 20)
            $progLbl.Font     = New-Object System.Drawing.Font('Segoe UI', 8)
            $progLbl.Text     = ''

            $progBar              = New-Object System.Windows.Forms.ProgressBar
            $progBar.Location     = New-Object System.Drawing.Point(12, 45)
            $progBar.Size         = New-Object System.Drawing.Size(390, 22)
            $progBar.Minimum      = 0
            $progBar.Maximum      = $toDelete.Count
            $progBar.Value        = 0

            $progForm.Controls.AddRange(@($progLbl, $progBar))
            $progForm.Show()
            $progForm.Refresh()

            $deleted = New-Object System.Collections.ArrayList
            $errors  = New-Object System.Collections.ArrayList

            # Apre una nuova sessione dedicata all'eliminazione:
            # la sessione iniziale e' stata chiusa dopo la lettura dei dati.
            try {
                Connect-NetScaler -IP $NSAddress -Credential $script:LastCredential | Out-Null
            }
            catch {
                $progForm.Close()
                $progForm.Dispose()
                [System.Windows.Forms.MessageBox]::Show(
                    "Impossibile connettersi al NetScaler per eseguire l'eliminazione:`n$_",
                    'Errore di connessione',
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Error
                ) | Out-Null
                return
            }

            try {
                foreach ($displayPath in $toDelete) {
                    $progLbl.Text = "Eliminazione: $displayPath"
                    $progForm.Refresh()
                    try {
                        $fileObj = $unusedFileMap[$displayPath]
                        Remove-SSLFile -FileName $fileObj.FileName -FileLocation $fileObj.FileLocation
                        [void]$deleted.Add($displayPath)
                    }
                    catch {
                        [void]$errors.Add("  - $displayPath`: $($_.Exception.Message)")
                    }
                    $progBar.Value++
                    $progForm.Refresh()
                }
            }
            finally {
                Disconnect-NetScaler
                $progForm.Close()
                $progForm.Dispose()
            }

            # Report finale
            $report = "Eliminati correttamente: $($deleted.Count) / $($toDelete.Count) file."
            if ($errors.Count -gt 0) {
                $report += "`n`nErrori durante l'eliminazione ($($errors.Count) file):`n" +
                           ($errors -join "`n")
                [System.Windows.Forms.MessageBox]::Show(
                    $report,
                    'Completato con errori',
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) | Out-Null
            }
            else {
                [System.Windows.Forms.MessageBox]::Show(
                    $report,
                    'Operazione completata',
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Information
                ) | Out-Null
            }

            # ── Refresh: rilegge i dati dal NetScaler e aggiorna tutte le tab ──
            if ($deleted.Count -gt 0) {
                $splashR = Show-SplashForm -Message "Aggiornamento dati da $NSAddress..."
                try {
                    Connect-NetScaler -IP $NSAddress -Credential $script:LastCredential

                    $splashR.Controls['StatusLabel'].Text = 'Recupero certificati SSL...'
                    $splashR.Refresh()
                    $newCertKeys = Get-SSLCertKeys

                    $splashR.Controls['StatusLabel'].Text = 'Recupero file in /nsconfig/ssl...'
                    $splashR.Refresh()
                    $newAllFiles = Get-SSLFolderFiles

                    $splashR.Controls['StatusLabel'].Text = 'Analisi file non referenziati...'
                    $splashR.Refresh()
                    $newUnused = Get-UnusedFiles -CertKeys $newCertKeys -AllFiles $newAllFiles

                    # Aggiorna TAB 2: lista tutti i file
                    $lstFiles.Items.Clear()
                    $unusedSet.Clear()
                    foreach ($uf in $newUnused) { [void]$unusedSet.Add($uf.DisplayPath) }
                    foreach ($f in ($newAllFiles | Sort-Object -Property { $_.DisplayPath.ToLower() })) {
                        [void]$lstFiles.Items.Add($f.DisplayPath)
                    }
                    $tabFiles.Text = "File in /nsconfig/ssl ($($newAllFiles.Count))"

                    # Aggiorna TAB 3: lista file non utilizzati
                    $clb.Items.Clear()
                    foreach ($f in ($newUnused | Sort-Object -Property { $_.DisplayPath.ToLower() })) {
                        [void]$clb.Items.Add($f.DisplayPath, $false)
                    }
                    $tabUnused.Text = "! File non utilizzati ($($clb.Items.Count))"

                    # Aggiorna la lookup map con i nuovi dati
                    $unusedFileMap.Clear()
                    foreach ($uf in $newUnused) { $unusedFileMap[$uf.DisplayPath] = $uf }

                    # Aggiorna status bar
                    $statusLbl.Text = ("  NetScaler: $NSAddress    " +
                        "Certificati configurati: $($newCertKeys.Count)    " +
                        "File totali: $($newAllFiles.Count)    " +
                        "File non utilizzati: $($newUnused.Count)")
                }
                catch {
                    [System.Windows.Forms.MessageBox]::Show(
                        "Impossibile aggiornare i dati:`n$_",
                        'Errore refresh',
                        [System.Windows.Forms.MessageBoxButtons]::OK,
                        [System.Windows.Forms.MessageBoxIcon]::Warning
                    ) | Out-Null
                }
                finally {
                    Disconnect-NetScaler
                    $splashR.Close()
                    $splashR.Dispose()
                }

                # Scroll in cima alla CLB dopo refresh
                if ($clb.Items.Count -gt 0) {
                    [void][NativeMethods]::SendMessage(
                        $clb.Handle,
                        [NativeMethods]::LB_SETTOPINDEX,
                        [IntPtr]::Zero,
                        [IntPtr]::Zero
                    )
                }
            }
        }) # fine Add_Click Elimina

        $pnlButtons.Controls.AddRange(@($btnSelAll, $btnDesAll, $btnDelete))
        # Ordine di aggiunta per il Dock layout in WinForms:
        # WinForms processa i controlli Docked in ordine INVERSO di aggiunta
        # (l'ultimo aggiunto viene processato per primo).
        # Per ottenere: Top(label) | Fill(clb) | Bottom(buttons)
        # si deve aggiungere nell'ordine: Fill, Top, Bottom.
        # cosi' il layout manager processa: Bottom -> Top -> Fill
        $pnlUnused.Controls.Add($clb)         # Fill  - aggiunto 1°, processato 3°
        $pnlUnused.Controls.Add($pnlTop)      # Top   - aggiunto 2°, processato 2°
        $pnlUnused.Controls.Add($pnlButtons)  # Bottom- aggiunto 3°, processato 1°
        $tabUnused.Controls.Add($pnlUnused)
    }

    # ── Assembla TabControl ────────────────────────────────────────────────────
    $tabs.TabPages.AddRange(@($tabCerts, $tabFiles, $tabUnused))

    # La selezione del tab e il reset TopIndex vengono fatti in Add_Shown
    # (vedi sotto), dopo che WinForms ha completato il primo layout.
    # SelectedIndexChanged resetta lo scroll ogni volta che si torna al tab 3.
    $tabs.Add_SelectedIndexChanged({
        if ($tabs.SelectedTab -eq $tabUnused -and $null -ne $clb) {
            [void][NativeMethods]::SendMessage(
                $clb.Handle,
                [NativeMethods]::LB_SETTOPINDEX,
                [IntPtr]::Zero,
                [IntPtr]::Zero
            )
        }
    })

    # ── Status bar ────────────────────────────────────────────────────────────
    $statusStrip = New-Object System.Windows.Forms.StatusStrip
    $statusLbl   = New-Object System.Windows.Forms.ToolStripStatusLabel
    $statusLbl.Text = ("  NetScaler: $NSAddress    " +
                       "Certificati configurati: $($CertKeys.Count)    " +
                       "File totali: $($AllFiles.Count)    " +
                       "File non utilizzati: $($UnusedFiles.Count)")

    # Aggiorna la status bar con il conteggio reale dalla CLB dopo che la form e' visibile
    # (puo' differire da $UnusedFiles.Count solo in caso di DisplayPath duplicati)
    $form.Add_Shown({
        # Seleziona il tab 3 dopo il primo layout completo.
        # Usa SendMessage Win32 (LB_SETTOPINDEX) invece di TopIndex:
        # TopIndex in PS 5.1/ISE non e' affidabile prima che la form sia visibile.
        if ($UnusedFiles.Count -gt 0) {
            $tabs.SelectedTab = $tabUnused
        }
        if ($null -ne $clb) {
            [void][NativeMethods]::SendMessage(
                $clb.Handle,
                [NativeMethods]::LB_SETTOPINDEX,
                [IntPtr]::Zero,
                [IntPtr]::Zero
            )
        }
    })
    $statusLbl.Spring    = $true
    $statusLbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    [void]$statusStrip.Items.Add($statusLbl)

    $form.Controls.Add($tabs)
    $form.Controls.Add($statusStrip)

    [void]$form.ShowDialog()
    $form.Dispose()
}
#endregion

# ═══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════
function Main {

    # ── 1. Recupera indirizzo IP/hostname ──────────────────────────────────────
    if ([string]::IsNullOrWhiteSpace($NetScalerIP)) {
        $NetScalerIP = Show-InputDialog -Default '192.168.1.1'
        if ([string]::IsNullOrWhiteSpace($NetScalerIP)) {
            Write-Host 'Operazione annullata dall''utente.' -ForegroundColor Yellow
            return
        }
    }

    # ── 2. Credenziali ─────────────────────────────────────────────────────────
    $credential = $null
    try {
        $credential = Get-Credential `
            -Message "Credenziali di accesso al NetScaler: $NetScalerIP" `
            -UserName 'nsroot'
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show(
            "Errore durante l'acquisizione delle credenziali:`n$_",
            'Errore credenziali',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
        return
    }

    if ($null -eq $credential) {
        Write-Host 'Credenziali non fornite. Operazione annullata.' -ForegroundColor Yellow
        return
    }

    # Salva le credenziali a scope script per il refresh post-eliminazione
    $script:LastCredential = $credential

    # ── 3. Connessione e raccolta dati ─────────────────────────────────────────
    $splash = Show-SplashForm -Message "Connessione a $NetScalerIP..."

    $certKeys    = $null
    $allFiles    = $null
    $unusedFiles = $null
    $dataOk      = $false

    try {
        # Login
        $splash.Controls['StatusLabel'].Text = "Login in corso su $NetScalerIP..."
        $splash.Refresh()
        Connect-NetScaler -IP $NetScalerIP -Credential $credential

        # Certificati SSL configurati
        $splash.Controls['StatusLabel'].Text = 'Recupero certificati SSL (sslcertkey)...'
        $splash.Refresh()
        $certKeys = Get-SSLCertKeys

        # File fisici in /nsconfig/ssl
        $splash.Controls['StatusLabel'].Text = 'Recupero file in /nsconfig/ssl (systemfile)...'
        $splash.Refresh()
        $allFiles = Get-SSLFolderFiles

        # Calcola file non utilizzati
        $splash.Controls['StatusLabel'].Text = 'Analisi file non referenziati...'
        $splash.Refresh()
        $unusedFiles = Get-UnusedFiles -CertKeys $certKeys -AllFiles $allFiles

        $dataOk = $true
    }
    catch {
        $errMsg = $_.Exception.Message
        $splash.Hide()

        [System.Windows.Forms.MessageBox]::Show(
            "Si e' verificato un errore durante la connessione o il recupero dei dati:`n`n$errMsg",
            'Errore di connessione',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
    finally {
        # Il logout avviene sempre, anche in caso di errore parziale
        Disconnect-NetScaler

        $splash.Close()
        $splash.Dispose()
    }

    # ── 4. Mostra interfaccia principale ───────────────────────────────────────
    if ($dataOk) {
        Show-MainWindow `
            -NSAddress   $NetScalerIP `
            -CertKeys    $certKeys `
            -AllFiles    $allFiles `
            -UnusedFiles $unusedFiles
    }
}

# Avvio
Main