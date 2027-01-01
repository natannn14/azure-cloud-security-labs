// Secure baseline for the Azure lab: NSG, Storage, Key Vault.
// Status: deployed twice, audited and deleted. Always run what-if first:
//   az deployment group what-if -g rg-lab-security -f infra/main.bicep
// Cost note: NSG and Key Vault are low cost; storage is pay-per-use.
// Tear down the lab resource group the same day. See docs/cost-and-safety.md.

@description('Azure region for lab resources')
param location string = resourceGroup().location

@description('Your public IP in CIDR form, e.g. 203.0.113.10/32. Never use 0.0.0.0/0 for SSH.')
param adminSourcePrefix string

@description('Globally unique storage account name, lowercase letters and numbers')
@minLength(3)
@maxLength(24)
param storageAccountName string

@description('Purge protection is irreversible and blocks same-day teardown; keep false for labs')
param enablePurgeProtection bool = false

@description('Globally unique Key Vault name')
@minLength(3)
@maxLength(24)
param keyVaultName string

@description('Tags applied to every resource')
param tags object = {}

// NOTE: Bicep `assert` is still experimental (BCP349 without the Assertions
// feature flag), so this template does not use it. The guard against an
// internet-wide admin prefix lives in the what-if review and in
// scripts/audit_azure.py, which flags SSH open to the internet.
// Never pass 0.0.0.0/0, *, or Internet as adminSourcePrefix.

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-lab-vm'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'AllowSSHFromAdminOnly'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: adminSourcePrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
      {
        name: 'DenySSHFromInternet'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Deny'
          protocol: 'Tcp'
          sourceAddressPrefix: 'Internet'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '22'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: 'vnet-lab'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: ['10.10.0.0/16']
    }
    subnets: [
      {
        name: 'snet-lab-vm'
        properties: {
          addressPrefix: '10.10.1.0/24'
          networkSecurityGroup: {
            id: nsg.id
          }
        }
      }
    ]
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
    }
  }
}

resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    // Azure does not accept false here: send true, or null to omit it.
    enablePurgeProtection: enablePurgeProtection ? true : null
    publicNetworkAccess: 'Disabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
    }
  }
}

output nsgId string = nsg.id
output storageAccountId string = storage.id
output keyVaultId string = keyVault.id
