// Container registry for the PKI instance (deployed first by the pipeline:
// the app image must exist before main.bicep deploys the Container App).
// Idempotent: re-deploying over an existing registry is a no-op.

@description('Registry name: alphanumeric, globally unique, e.g. "contosopkiacr".')
@minLength(5)
@maxLength(50)
param registryName string

param location string = resourceGroup().location

param tags object = {
  product: 'innovalift-pki'
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: registryName
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: {
    adminUserEnabled: false // pulls use managed identity + AcrPull, never admin credentials
  }
}

output loginServer string = registry.properties.loginServer
