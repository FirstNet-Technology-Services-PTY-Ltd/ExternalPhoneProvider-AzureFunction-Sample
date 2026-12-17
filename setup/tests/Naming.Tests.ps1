#Requires -Version 7.0
# Exact resource names (-ResourceNames), an organisation's own tags (-Tags) and an existing resource group
# (-UseExistingResourceGroup), for organisations whose Azure Policy requires its own naming and tags (FirstNet, Dec 2026).
param([string] $ModulePath = (Split-Path -Parent $PSScriptRoot), [string] $TemplatePath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$module = Import-Module (Join-Path $ModulePath 'support\Epp.Setup.psm1') -Force -PassThru
& $module {
    param($TemplatePath)

    function script:Assert($Condition, [string] $Message) { if (-not $Condition) { throw $Message } }
    function script:Assert-Throws([scriptblock] $Action, [string] $Pattern) {
        try { $null = & $Action }
        catch {
            Assert ($_.Exception.Message -match $Pattern) "Unexpected failure: $($_.Exception.Message)"
            return
        }
        throw "Expected failure matching '$Pattern'."
    }
    $subscription = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
    $appId = '11111111-1111-1111-1111-111111111111'

    # Without overrides: the prefix names, as before.
    $plain = Get-EppResourceNames -SubscriptionId $subscription -ApplicationId $appId -ResourcePrefix unit
    Assert ($plain.resourceGroup -cmatch '^unit-epp-rg-[0-9a-f]{8}$') 'Default names come from the prefix.'

    # Names a typical Cloud Adoption Framework naming policy requires (rg-, func-, asp-, appi-, kv-, st, law-, id-).
    $policy = @{
        resourceGroup = 'rg-plat01-san-fnsms'; functionApp = 'func-plat01-san-fnsms'; hostingPlan = 'asp-plat01-san-fnsms'
        applicationInsights = 'appi-plat01-san-fnsms'; keyVault = 'kv-plat01-san-fnsms'; storageAccount = 'stsanfnsmsplat01'
        logAnalytics = 'law-plat01-fnsms'; outboundIdentity = 'id-plat01-fnsms'
    }
    $named = Get-EppResourceNames -SubscriptionId $subscription -ApplicationId $appId -ResourcePrefix unit -Overrides $policy
    foreach ($key in $policy.Keys) { Assert ($named[$key] -ceq $policy[$key]) "The $key name must be used exactly." }
    $pending = Get-EppResourceNames -SubscriptionId $subscription -ResourcePrefix unit -PendingApplication -Overrides @{ functionapp = 'func-plat01-san-fnsms' }
    Assert ($pending.functionApp -ceq 'func-plat01-san-fnsms' -and $pending.keyVault.Contains('<app-id-hash>')) 'Keys are case-insensitive; names not given keep the prefix.'

    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ database = 'x' } } 'Unknown resource name key'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ storageAccount = 'st-san-fnsms' } } 'Invalid storageAccount name'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ storageAccount = 'stSanFnsms' } } 'lowercase'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ keyVault = 'kv-plat01-san-fnsms-production' } } 'Invalid keyVault name'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ keyVault = 'kv--plat01' } } 'Invalid keyVault name'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ resourceGroup = 'rg-plat01.' } } 'Invalid resourceGroup name'
    Assert-Throws { ConvertTo-EppResourceNameOverrides @{ functionApp = '-func' } } 'Invalid functionApp name'
    Assert ((ConvertTo-EppResourceNameOverrides $null).Count -eq 0) 'No overrides is fine.'

    $tags = ConvertTo-EppTags @{ CostCentre = 'IT-123'; Environment = 'prod' }
    Assert ($tags['CostCentre'] -ceq 'IT-123' -and $tags.Count -eq 2) 'Tags are kept.'
    Assert-Throws { ConvertTo-EppTags @{ managedBy = 'me' } } 'set by the setup'
    Assert-Throws { ConvertTo-EppTags @{ EPPAPPLICATIONID = 'x' } } 'set by the setup'
    Assert-Throws { ConvertTo-EppTags @{ 'a/b' = 'x' } } 'Invalid tag name'
    Assert-Throws { ConvertTo-EppTags @{ owner = ('x' * 257) } } 'at most 256'
    $many = @{}; 1..41 | ForEach-Object { $many["t$_"] = 'x' }
    Assert-Throws { ConvertTo-EppTags $many } 'at most 40 tags'

    # An existing resource group: deployed into, never changed; another EPP application's group is refused.
    $script:Group = @{ exists = 'false'; tags = $null }
    function script:Invoke-EppAz {
        $text = $args -join ' '
        if ($text -like 'group exists*') { return $script:Group.exists }
        if ($text -like 'group show*') { return ($script:Group.tags | ConvertTo-Json -Compress) }
        if ($text -like 'appservice plan list*') { return '[]' }
        throw "Unexpected az call: $text"
    }
    $inputs = @{ SubscriptionId = $subscription; ApplicationId = $appId; Language = 'javascript'; ServicePlan = 'FC1'; UseExistingResourceGroup = $true }
    Assert-Throws { Assert-EppResourceGroup -Inputs $inputs -Names $named } "doesn't exist"
    $script:Group = @{ exists = 'true'; tags = @{ CostCentre = 'IT-123' } }
    Assert-EppResourceGroup -Inputs $inputs -Names $named
    $script:Group = @{ exists = 'true'; tags = $null }
    Assert-EppResourceGroup -Inputs $inputs -Names $named
    $script:Group = @{ exists = 'true'; tags = @{ managedBy = 'EPP-Setup'; eppApplicationId = '99999999-9999-9999-9999-999999999999' } }
    Assert-Throws { Assert-EppResourceGroup -Inputs $inputs -Names $named } 'another EPP application'
    $inputs.UseExistingResourceGroup = $false
    $script:Group = @{ exists = 'true'; tags = @{ CostCentre = 'IT-123' } }
    Assert-Throws { Assert-EppResourceGroup -Inputs $inputs -Names $named } 'UseExistingResourceGroup'

    if ($TemplatePath) {
        $template = Get-Content -LiteralPath $TemplatePath -Raw | ConvertFrom-Json -AsHashtable
        Assert ($template.parameters.useExistingResourceGroup.defaultValue -eq $false) 'A new resource group is the default.'
        Assert ($template.parameters.extraTags.type -ceq 'object') 'The template takes the organisation''s tags.'
        $group = $template.resources | Where-Object type -eq 'Microsoft.Resources/resourceGroups'
        Assert ($group.condition -ceq "[not(parameters('useExistingResourceGroup'))]") 'An existing resource group is never deployed (changed).'
        Assert ($group.tags -is [string] -and $group.tags.StartsWith("[union(parameters('extraTags')")) 'A created group carries the organisation''s tags, the setup''s winning.'
        $inner = ($template.resources | Where-Object type -eq 'Microsoft.Resources/deployments').properties.template
        Assert ($inner.variables.tags -is [string] -and $inner.variables.tags.StartsWith("[union(parameters('extraTags')")) 'Every resource carries the organisation''s tags, the setup''s winning.'
    }
    Write-Host 'Naming, tags and existing resource group tests passed.'
} $TemplatePath
Remove-Module -ModuleInfo $module
