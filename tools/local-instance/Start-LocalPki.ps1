<#
.SYNOPSIS
Runs a local instance of the PKI service for client smoke tests.

.DESCRIPTION
Starts the service from source on this machine with:
- an ephemeral CA, generated in memory at every start (nothing is signed by a
  real CA, and no Key Vault is involved),
- a SQLite ledger in a local file, recreated at every start because the CA
  changes at every start,
- Entra ID authentication against the given tenant, so a client presents the
  same delegated token it would present to a real instance,
- one client entry for the provisioning station's public client and one
  profile per name given in -ProfileNames.

Never use this configuration for anything but local testing.
See docs/operators/local-instance.md.

.EXAMPLE
./tools/local-instance/Start-LocalPki.ps1 -TenantId <tenant id> -PkiAppId <PKI API application id> -ClientAppId <station client id>
#>
[CmdletBinding()]
param(
    # Directory (tenant) id of the tenant that hosts the PKI API registration.
    [Parameter(Mandatory)] [string] $TenantId,

    # Application (client) id of the PKI API registration in that tenant.
    [Parameter(Mandatory)] [string] $PkiAppId,

    # Profiles to configure. Each gets EC-P256, ES256, clientAuth, 365 days,
    # the default CN pattern, CN-only subjects and no allowlist.
    [string[]] $ProfileNames = @("container-identity-slot1"),

    # The calling application of the single client entry: the provisioning
    # station's public client ('client_id' in the 'entra' block of the
    # station's configuration).
    [Parameter(Mandatory)] [string] $ClientAppId,

    # The app role the client entry requires in the token.
    [string] $Role = "pki.sign",

    [int] $RateLimitPerMinute = 30,
    [int] $DailyQuota = 1000,

    [string] $DatabasePath = (Join-Path ([IO.Path]::GetTempPath()) "innovalift-pki-local.db"),

    # "https" listens on https://localhost:7225 and http://localhost:5037,
    # "http" listens on http://localhost:5037 only.
    [ValidateSet("http", "https")] [string] $Scheme = "https"
)

$ErrorActionPreference = "Stop"

# pwsh -File passes "a,b" as one string: accept a comma-separated list too.
$ProfileNames = @($ProfileNames | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$settings = [ordered]@{
    "ASPNETCORE_ENVIRONMENT"            = "Development"
    "Pki__UseEphemeralSigner"           = "true"
    "Pki__Database__Provider"           = "Sqlite"
    "ConnectionStrings__PkiDatabase"    = "Data Source=$DatabasePath"
    "Authentication__Entra__TenantId"   = $TenantId
    "Authentication__Entra__Audience"   = "api://$PkiAppId"
    "Pki__Clients__0__Name"             = "local-station"
    "Pki__Clients__0__Auth__Type"       = "entra"
    "Pki__Clients__0__Auth__AppId"      = $ClientAppId
    "Pki__Clients__0__Auth__Role"       = $Role
    "Pki__Clients__0__Scopes__0"        = "sign"
    "Pki__Clients__0__Scopes__1"        = "read"
    "Pki__Clients__0__RateLimitPerMinute" = "$RateLimitPerMinute"
    "Pki__Clients__0__DailyQuota"       = "$DailyQuota"
}

for ($i = 0; $i -lt $ProfileNames.Count; $i++) {
    $name = $ProfileNames[$i]
    $settings["Pki__Profiles__${name}__ValidityDays"] = "365"
    $settings["Pki__Profiles__${name}__Eku__0"] = "clientAuth"
    $settings["Pki__Clients__0__Profiles__$i"] = $name
}

# Process scope only: nothing outlives this PowerShell process. The names
# contain hyphens, which the $env: syntax cannot express.
foreach ($key in $settings.Keys) {
    [Environment]::SetEnvironmentVariable($key, $settings[$key], "Process")
}

# The ephemeral CA is new at every start: a ledger kept from a previous run
# would answer idempotent retries with certificates of a CA that no longer
# exists.
foreach ($file in @($DatabasePath, "$DatabasePath-wal", "$DatabasePath-shm")) {
    if (Test-Path $file) { Remove-Item $file -Force }
}

$project = Join-Path $PSScriptRoot "..\..\src\Innovalift.Pki.Api"
Write-Host "Local PKI: tenant $TenantId, audience api://$PkiAppId, profiles $($ProfileNames -join ', ')"
Write-Host "Ledger: $DatabasePath (recreated). CA: ephemeral, new at every start - re-pin after each restart."
dotnet run --project $project --launch-profile $Scheme
