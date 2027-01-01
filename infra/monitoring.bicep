// Key Vault audit logging into Log Analytics.
// Resource-group scope: deploy after main.bicep, into the same resource group.
// Status: deployed once, settings read back; no log arrived before it was deleted.

@description('Azure region for the workspace')
param location string = resourceGroup().location

@description('Tags applied to the workspace')
param tags object = {}

@description('Name of the Key Vault created by main.bicep')
@minLength(3)
@maxLength(24)
param keyVaultName string

@description('Log Analytics workspace name')
@minLength(4)
@maxLength(63)
param workspaceName string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
    workspaceCapping: {
      // Daily cap to bound lab cost. Bicep has no float literals.
      dailyQuotaGb: json('0.1')
    }
    // Diagnostic settings use a private Microsoft channel, so this does not
    // block the Key Vault logs below.
    publicNetworkAccessForIngestion: 'Disabled'
    // Accepted exception: query access stays public because the KQL queries are
    // run from the owner's laptop. Entra ID sign-in plus RBAC are still
    // required. Closing it needs Private Link, which this lab does not build.
    publicNetworkAccessForQuery: 'Enabled'
    features: {
      disableLocalAuth: true
    }
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: keyVaultName
}

resource keyVaultAudit 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'diag-keyvault-audit'
  scope: keyVault
  properties: {
    workspaceId: workspace.id
    // Resource-specific table: AZKVAuditLogs, not AzureDiagnostics.
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      {
        category: 'AuditEvent'
        enabled: true
      }
    ]
  }
}

output workspaceName string = workspace.name
