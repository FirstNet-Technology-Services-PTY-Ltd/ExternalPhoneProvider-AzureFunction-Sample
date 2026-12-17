targetScope = 'subscription'

@description('The exact resource names displayed in the approved setup plan.')
param resourceNames object

param location string
param tenantId string
param applicationId string
param callerApplicationId string
param deployerObjectId string
param providerSettings object
param packageBlobName string
@allowed(['javascript', 'dotnet', 'python'])
param language string
param remoteBuild bool
@allowed(['FC1', 'EP1'])
param servicePlan string = 'EP1'

@allowed([1, 2])
param tokenVersion int

@description('The organisation\'s own tags, on every resource and on a resource group the setup creates. The setup\'s tags win.')
param extraTags object = {}

@description('Deploy into an existing resource group, without creating or changing the group itself.')
param useExistingResourceGroup bool = false

resource resourceGroup 'Microsoft.Resources/resourceGroups@2024-03-01' = if (!useExistingResourceGroup) {
  name: resourceNames.resourceGroup
  location: location
  tags: union(extraTags, {
    managedBy: 'EPP-Setup'
    eppApplicationId: applicationId
    eppLanguage: language
    eppServicePlan: servicePlan
  })
}

module endpoint 'resources.bicep' = {
  name: 'epp-endpoint'
  scope: az.resourceGroup(resourceNames.resourceGroup)
  dependsOn: [resourceGroup]
  params: {
    extraTags: extraTags
    resourceNames: resourceNames
    location: location
    tenantId: tenantId
    applicationId: applicationId
    callerApplicationId: callerApplicationId
    deployerObjectId: deployerObjectId
    tokenVersion: tokenVersion
    providerSettings: providerSettings
    packageBlobName: packageBlobName
    language: language
    remoteBuild: remoteBuild
    servicePlan: servicePlan
  }
}

output resourceGroupName string = resourceNames.resourceGroup
output functionAppName string = endpoint.outputs.functionAppName
output storageAccountName string = endpoint.outputs.storageAccountName
output keyVaultName string = endpoint.outputs.keyVaultName
output outboundPrincipalId string = endpoint.outputs.outboundPrincipalId
output endpointUrl string = endpoint.outputs.endpointUrl
output identifierUri string = endpoint.outputs.identifierUri
output packageContainerUrl string = endpoint.outputs.packageContainerUrl
