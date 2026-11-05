// Innovalift PKI Service — per-company Azure footprint (spec section 4).
// Deploy into a DEDICATED resource group: the PKI's lifecycle (decades) and
// minimal RBAC are the opposite of an application environment's.
//
//   az deployment group create -g <pki-rg> -f main.bicep -p @<instance parameters file>
//
// The instance parameters file is written from main.parameters.example.json and
// kept outside the repository: the pipeline downloads it from its project's
// secure files (deployment guide section 3).
//
// The pipeline deploys iac/acr.bicep first (image registry), builds the image,
// then deploys this template. Migrations are applied by the pipeline's
// explicit migration stage, never on service start (spec section 9).

@description('Prefix for resource names, e.g. "contoso-pki".')
@minLength(3)
@maxLength(20)
param namePrefix string

param location string = resourceGroup().location

@description('Container image for the service, e.g. contosopkiacr.azurecr.io/innovalift-pki:<tag>.')
param containerImage string

@description('Name of the container registry deployed by acr.bicep in this resource group. Empty = public image, no registry wiring.')
param containerRegistryName string = ''

@description('true = internal-only ingress, for an instance that only workloads inside its Container Apps environment call (spec section 4). An instance called by provisioning stations over the internet keeps false.')
param internalOnlyIngress bool = false

@description('Entra group object id that becomes the SQL Entra admin (applies migrations and creates the service user).')
param sqlEntraAdminGroupObjectId string

@description('Display name of the SQL Entra admin group.')
param sqlEntraAdminGroupName string

@description('Service tier of the issuance ledger: Basic (2 GB) or S0 (Standard, 250 GB). Move to S0 before the ledger fills up (deployment guide section 9).')
@allowed([
  'Basic'
  'S0'
])
param sqlSkuName string = 'Basic'

@description('Issuance alert: fires when sign requests in 15 minutes exceed this (spec section 7.5 silent over-production control).')
param abnormalIssuanceThreshold int = 100

@description('Addresses the abnormal-issuance alert mails, preferably a shared mailbox. Empty = no action group, and the alert notifies nobody. Each new address must confirm a one-time passcode within 30 minutes of the deployment (deployment guide section 3.4).')
param alertEmailReceivers array = []

@description('Key Vault key id of the issuing intermediate (runbook 02). Empty = BOOTSTRAP MODE: the app runs with an ephemeral in-memory chain until the ceremony provides the real key. Do not leave empty once clients are configured.')
param keyVaultKeyId string = ''

@description('Public PEM of the company root CA (runbook 01). Empty until the ceremony runs.')
param rootPem string = ''

@description('Public PEM of the issuing intermediate CA (runbook 02). Empty until the ceremony runs.')
param intermediatePem string = ''

@description('''Instance configuration as container environment variables: an array of { name, value }
objects appended verbatim to the container's env. This is where profiles, clients and the
authentication mechanism travel (deployment guide section 7), e.g.
  { name: 'Pki__Profiles__container-identity-slot1__ValidityDays', value: '365' }
Only non-secret values belong here - they travel in the instance parameters file and are visible
in the deployment history. Setting these directly on the container app instead is wiped by the next
deployment (runbook 02, step 5).''')
param instanceEnv array = []

param tags object = {
  product: 'innovalift-pki'
}

var keyVaultName = '${namePrefix}-kv'
var sqlServerName = '${namePrefix}-sql'
var sqlDatabaseName = 'pki-ledger'
var containerAppName = '${namePrefix}-app'
var containerEnvName = '${namePrefix}-cae'
var logAnalyticsName = '${namePrefix}-log'
var appInsightsName = '${namePrefix}-appi'
var identityName = '${namePrefix}-id'

// --- Service identity ---------------------------------------------------------
// User-assigned so role assignments (AcrPull, Key Vault) exist BEFORE the
// Container App first pulls an image or signs.
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: identityName
  location: location
  tags: tags
}

// --- Key custody (spec P3, section 7.2) --------------------------------------
// Holds the intermediate signing key and nothing else of the app's.
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  tags: tags
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: tenant().tenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: 'Enabled'
  }
}

// Key Vault Crypto User: data-plane cryptographic use (sign) and key read.
// The vault holds only the intermediate key, so vault scope == key scope here.
var keyVaultCryptoUserRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions', '12338af0-0e69-4776-bea7-57ae8d297424')

resource cryptoUserAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(keyVault.id, identity.id, keyVaultCryptoUserRoleId)
  scope: keyVault
  properties: {
    principalId: identity.properties.principalId
    roleDefinitionId: keyVaultCryptoUserRoleId
    principalType: 'ServicePrincipal'
  }
}

// --- Image registry pull permission ------------------------------------------
var acrPullRoleId = subscriptionResourceId(
  'Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = if (!empty(containerRegistryName)) {
  name: containerRegistryName
}

resource acrPullAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(containerRegistryName)) {
  name: guid(resourceGroup().id, identityName, acrPullRoleId, containerRegistryName)
  scope: registry
  properties: {
    principalId: identity.properties.principalId
    roleDefinitionId: acrPullRoleId
    principalType: 'ServicePrincipal'
  }
}

// --- Issuance ledger (spec section 9) ----------------------------------------
resource sqlServer 'Microsoft.Sql/servers@2023-08-01-preview' = {
  name: sqlServerName
  location: location
  tags: tags
  properties: {
    minimalTlsVersion: '1.2'
    administrators: {
      administratorType: 'ActiveDirectory'
      azureADOnlyAuthentication: true
      login: sqlEntraAdminGroupName
      sid: sqlEntraAdminGroupObjectId
      tenantId: tenant().tenantId
      principalType: 'Group'
    }
  }
}

// Basic (DTU) by default, always on. Serverless never auto-pauses here: the
// readiness probe opens a SQL connection every 15s, so it bills its minimum
// compute around the clock, at many times the price of Basic. Basic caps the
// ledger at 2 GB; set sqlSkuName to S0 (online, same template) before it fills
// up, because a full ledger stops issuance (spec P11). See the deployment
// guide, section 9.
var sqlSkus = {
  Basic: {
    tier: 'Basic'
    maxSizeBytes: 2147483648
  }
  S0: {
    tier: 'Standard'
    maxSizeBytes: 268435456000
  }
}

resource sqlDatabase 'Microsoft.Sql/servers/databases@2023-08-01-preview' = {
  parent: sqlServer
  name: sqlDatabaseName
  location: location
  tags: tags
  sku: {
    name: sqlSkuName
    tier: sqlSkus[sqlSkuName].tier
  }
  properties: {
    maxSizeBytes: sqlSkus[sqlSkuName].maxSizeBytes
    zoneRedundant: false
  }
}

resource sqlAllowAzureServices 'Microsoft.Sql/servers/firewallRules@2023-08-01-preview' = {
  parent: sqlServer
  name: 'AllowAzureServices'
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '0.0.0.0'
  }
}

// --- Observability (spec section 4) ------------------------------------------
resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logAnalyticsName
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 90
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: appInsightsName
  location: location
  tags: tags
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logAnalytics.id
  }
}

// --- Service host (spec section 4: Azure Container Apps + managed identity) --
resource containerEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: containerEnvName
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

var baseEnv = [
  {
    name: 'APPLICATIONINSIGHTS_CONNECTION_STRING'
    value: appInsights.properties.ConnectionString
  }
  {
    // Managed-identity SQL access: no secret anywhere (spec section 11).
    name: 'ConnectionStrings__PkiDatabase'
    value: 'Server=tcp:${sqlServer.properties.fullyQualifiedDomainName},1433;Database=${sqlDatabaseName};Authentication=Active Directory Default;Encrypt=True;'
  }
  {
    // DefaultAzureCredential resolves to the user-assigned identity.
    name: 'AZURE_CLIENT_ID'
    value: identity.properties.clientId
  }
]

// Empty keyVaultKeyId = bootstrap mode (ephemeral in-memory chain) so the app
// can start before the ceremonies run. With no configured clients it can sign
// nothing; replace with the real key id as soon as runbook 02 completes.
var signerEnv = empty(keyVaultKeyId) ? [
  {
    name: 'Pki__UseEphemeralSigner'
    value: 'true'
  }
] : [
  {
    name: 'Pki__Ca__KeyVaultKeyId'
    value: keyVaultKeyId
  }
]

var caEnv = concat(
  empty(rootPem) ? [] : [{ name: 'Pki__Ca__RootPem', value: rootPem }],
  empty(intermediatePem) ? [] : [{ name: 'Pki__Ca__IntermediatePem', value: intermediatePem }])

resource containerApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: containerAppName
  location: location
  tags: tags
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  dependsOn: [
    acrPullAssignment // pull permission must exist before the first image pull
  ]
  properties: {
    managedEnvironmentId: containerEnv.id
    configuration: {
      ingress: {
        external: !internalOnlyIngress
        targetPort: 8080
        transport: 'http'
        clientCertificateMode: 'accept' // direct-topology mTLS stations (spec section 7.1)
      }
      registries: empty(containerRegistryName) ? null : [
        {
          server: '${containerRegistryName}${environment().suffixes.acrLoginServer}'
          identity: identity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'pki'
          image: containerImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: concat(baseEnv, signerEnv, caEnv, instanceEnv)
          probes: [
            {
              // Process-alive only: no dependency checks, so a SQL/KV hiccup
              // never becomes a restart loop.
              type: 'Liveness'
              httpGet: { path: '/health/live', port: 8080 }
              initialDelaySeconds: 10
              periodSeconds: 30
              timeoutSeconds: 3
              failureThreshold: 3
            }
            {
              // Dependency checks (SQL + Key Vault), each bounded at 5s in
              // code; probe timeout sits above that bound with margin.
              type: 'Readiness'
              httpGet: { path: '/health/ready', port: 8080 }
              initialDelaySeconds: 5
              periodSeconds: 15
              timeoutSeconds: 8
              failureThreshold: 3
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 2
      }
    }
  }
}

// --- Abnormal issuance-rate alert (spec section 7.5) --------------------------
// With no addresses there is no action group and the rule carries no actions
// property at all, so a deployment changes nothing on it. Emptying the list
// later unlinks the rule; the group stays, unused, under the delete lock.
var notifyAlert = !empty(alertEmailReceivers)

resource alertActionGroup 'Microsoft.Insights/actionGroups@2023-01-01' = if (notifyAlert) {
  name: '${namePrefix}-alerts'
  location: 'global'
  tags: tags
  properties: {
    groupShortName: 'pki-alerts'
    enabled: true
    emailReceivers: [for (address, i) in alertEmailReceivers: {
      name: 'email-${i}'
      emailAddress: address
      useCommonAlertSchema: true
    }]
  }
}

resource issuanceRateAlert 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = {
  name: '${namePrefix}-abnormal-issuance-rate'
  location: location
  tags: tags
  properties: union({
    displayName: 'PKI abnormal issuance rate'
    description: 'Sign endpoint requests exceeded the expected production rate. Investigate for stolen credentials or over-production (spec section 7.5).'
    severity: 2
    enabled: true
    scopes: [appInsights.id]
    evaluationFrequency: 'PT15M'
    windowSize: 'PT15M'
    criteria: {
      allOf: [
        {
          query: 'requests | where url endswith "/api/v1/certificates/sign" | summarize count()'
          timeAggregation: 'Total'
          metricMeasureColumn: 'count_'
          operator: 'GreaterThan'
          threshold: abnormalIssuanceThreshold
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
  }, notifyAlert ? {
    actions: {
      actionGroups: [alertActionGroup.id]
    }
  } : {})
}

// --- Delete lock (spec section 4) --------------------------------------------
resource deleteLock 'Microsoft.Authorization/locks@2020-05-01' = {
  name: '${namePrefix}-do-not-delete'
  properties: {
    level: 'CanNotDelete'
    notes: 'PKI resources outlive application environments (spec section 4). Remove the lock deliberately before any teardown.'
  }
}

output keyVaultUri string = keyVault.properties.vaultUri
output identityName string = identityName
output identityClientId string = identity.properties.clientId
output containerAppFqdn string = containerApp.properties.configuration.ingress.fqdn
output sqlServerFqdn string = sqlServer.properties.fullyQualifiedDomainName
output sqlDatabaseName string = sqlDatabaseName
