#Requires -Version 7.0
# Tests for Enable-FirstNetSms.ps1's decision logic (no Azure or Graph calls).
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\Enable-FirstNetSms.ps1')

function Assert($Condition, [string] $Message) { if (-not $Condition) { throw "FAILED: $Message" } }
function Assert-Throws([scriptblock] $Action, [string] $Pattern) {
    try { $null = & $Action } catch { Assert ($_.Exception.Message -match $Pattern) "Unexpected failure: $($_.Exception.Message)"; return }
    throw "FAILED: expected an error matching '$Pattern'"
}

$app = '77777777-7777-7777-7777-777777777777'
$url = 'https://fnetsms-epp-func-1a2b3c4d.azurewebsites.net/api/SendOtp'
$group = 'd36eb061-3b4c-4d09-a2ab-abeb0a4295d3'

# --- setup code: FNSMS1. + base64url(JSON), decodable by the FirstNet console
$deployment = [pscustomobject]@{
    tenantId = '66666666-6666-6666-6666-666666666666'; applicationId = $app; endpointUrl = $url
    resources = [pscustomobject]@{ resourceGroup = 'fnetsms-epp-rg-1a2b3c4d'; functionApp = 'fnetsms-epp-func-1a2b3c4d' }
}
$code = ConvertTo-FirstNetSetupCode $deployment -Organization 'Contoso Ltd' -Contact 'it@contoso.example' -Region 'southafricanorth'
Assert ($code -cmatch '^FNSMS1\.[A-Za-z0-9_-]+$') 'setup code is prefix + base64url without padding'
$b64 = $code.Substring(7).Replace('-', '+').Replace('_', '/')
$b64 += '=' * ((4 - $b64.Length % 4) % 4)
$decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | ConvertFrom-Json
Assert ($decoded.v -eq 1 -and $decoded.appId -eq $app -and $decoded.tenantId -eq $deployment.tenantId) 'setup code carries the IDs'
Assert ($decoded.endpoint -eq $url -and $decoded.resourceGroup -eq 'fnetsms-epp-rg-1a2b3c4d' -and $decoded.org -eq 'Contoso Ltd') 'setup code carries endpoint, RG, org'

# --- prerequisite checks
Assert (Get-FirstNetRoleCheck @('Global Administrator')).Ok 'Global Administrator is enough'
$r = Get-FirstNetRoleCheck @('Application Administrator')
Assert (-not $r.Ok -and ($r.Missing -join ' ') -match 'Privileged Role Administrator') 'Application Administrator alone misses the Graph grant'
$r = Get-FirstNetRoleCheck @('Application Administrator', 'Privileged Role Administrator')
Assert ($r.Ok -and ($r.Warnings -join ' ') -match 'Authentication Policy Administrator') 'App Admin + PRA is enough, with a warning for -Activate'
Assert (-not (Get-FirstNetOwnerCheck @()).Ok) 'no Owner fails'
$o = Get-FirstNetOwnerCheck @(@{ condition = "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})))" })
Assert (-not $o.Ok -and $o.Reason -match 'assign all roles') 'a constrained Owner fails with the fix (31 Oct finding)'
Assert (Get-FirstNetOwnerCheck @(@{ condition = 'x' }, @{ condition = $null })).Ok 'one unconstrained Owner is enough'
# Licences only warn (Sean, 1 Dec 2026: Entra ID P1 or P2 is not required; Business Basic with security defaults works)
$basic = @{ skuPartNumber = 'Microsoft_365_Business_Basic_(no Teams)'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success' }, @{ servicePlanName = 'SHAREPOINTSTANDARD'; provisioningStatus = 'Success' }) }
Assert ((Get-FirstNetLicenceCheck @($basic)) -eq $true) 'Business Basic without P1 is a Microsoft 365 plan (fnentrademo, 1 Dec 2026)'
Assert ((Get-FirstNetLicenceCheck @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_STANDARD'; provisioningStatus = 'Success' }, @{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) })) -eq $true) 'a suite with P1 counts too'
Assert ((Get-FirstNetLicenceCheck @(@{ capabilityStatus = 'Suspended'; servicePlans = $basic.servicePlans })) -eq $false) 'a suspended SKU does not count'
Assert ((Get-FirstNetLicenceCheck @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'FLOW_FREE'; provisioningStatus = 'Success' }) })) -eq $false) 'a free Power Automate SKU is not a Microsoft 365 plan'
Assert ((Get-FirstNetLicenceCheck @()) -eq $false) 'no SKUs: no plan'
Assert ($null -eq (Get-FirstNetLicenceCheck $null)) 'no SKU list: cannot tell'
$deploySrc = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'Enable-FirstNetSms.ps1')
Assert ($deploySrc -notmatch "Write-FirstNetCheck \(Get-FirstNetLicenceCheck") 'the licence check never fails the prerequisites'
Assert ($script:MfaReminder -match 'per-user MFA.*Enable, then Enforce' -and $script:MfaReminder -match 'security defaults' -and $script:MfaReminder -match 'Conditional Access.*Entra ID P1') 'MFA reminder: per-user MFA or security defaults, Conditional Access only with P1'
Assert (Get-FirstNetRegionCheck @('East US', 'South Africa North') 'southafricanorth') 'region names match without spaces or case'
Assert (Get-FirstNetRegionCheck @('southafricanorth') 'southafricanorth') 'region matches as one value (1 Nov live run: a string reached [bool])'
Assert (-not (Get-FirstNetRegionCheck @('eastus') 'southafricanorth')) 'missing region fails'
Assert (-not (Get-FirstNetRegionCheck @() 'southafricanorth')) 'no regions fails'

# --- an organisation's naming and tags: passed to Microsoft's setup, and reused on a rerun
$h = ConvertTo-FirstNetHashtable ([pscustomobject]@{ resourceGroup = 'rg-plat01-san-fnsms'; storageAccount = 'stsanfnsmsplat01' })
Assert ($h -is [hashtable] -and $h.resourceGroup -eq 'rg-plat01-san-fnsms' -and $h.Count -eq 2) 'a saved summary''s names become a hashtable again'
foreach ($k in @('ResourceNames', 'Tags', 'UseExistingResourceGroup', 'ApplicationDisplayName')) {
    Assert ($deploySrc -match "setupArgs\.$k = ") "the first run passes -$k to Microsoft's setup"
}
Assert ($deploySrc -match "previous\.customResourceNames" -and $deploySrc -match "previous\.useExistingResourceGroup") 'a rerun reuses the names and the resource group choice'
Assert ($deploySrc -match "SourceRef = '4f11505589318134bddbfd3f78cd500427e80bab'") 'pinned to the setup commit with -ResourceNames, -Tags and -UseExistingResourceGroup'

# --- activation: SMS off -> pilot group only
$off = @{ state = 'disabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users'; isRegistrationRequired = $false; isUsableForSignIn = $true }); telecomProviderSettings = $null }
$a = Get-FirstNetActivation -Current $off -AppId $app -EndpointUrl $url -GroupId $group
Assert ($a.Mode -eq 'pilot-group' -and $a.Body.state -eq 'enabled') 'SMS off: enable it'
Assert (@($a.Body.includeTargets).Count -eq 1 -and $a.Body.includeTargets[0].id -eq $group) 'SMS off: pilot group only'
Assert ($a.Body.telecomProviderSettings.migrationPercentage -eq 100 -and -not $a.Body.telecomProviderSettings.isEvaluationModeEnabled) 'live, 100%'
Assert ((Get-FirstNetActivation -Current $off -AppId $app -EndpointUrl $url -GroupId $group -Evaluate).Body.telecomProviderSettings.isEvaluationModeEnabled) '-Evaluate sets evaluation mode'
Assert ($a.Summary -match 'was off here' -and $a.Summary -match 'who is in the group') 'SMS off: the plan says the group decides who uses FirstNet'
Assert ($a.Body.includeTargets[0].ContainsKey('isUsableForSignIn') -and $a.Body.includeTargets[0].isUsableForSignIn -eq $false) 'new SMS targets do not switch on SMS sign-in (Graph refuses it in new tenants, fnentrademo 1 Dec 2026)'


# --- activation: SMS already in use -> never narrow it; require -Percent
$inUse = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users' }); telecomProviderSettings = $null }
Assert-Throws { Get-FirstNetActivation -Current $inUse -AppId $app -EndpointUrl $url -GroupId $group } 'switch SMS off for everyone else.*-Percent'
Assert-Throws { Get-FirstNetActivation -Current $inUse -AppId $app -EndpointUrl $url -GroupId $group } 'only a share'
$a = Get-FirstNetActivation -Current $inUse -AppId $app -EndpointUrl $url -Percent 5
Assert ($a.Mode -eq 'existing-targets' -and -not $a.Body.ContainsKey('includeTargets') -and -not $a.Body.ContainsKey('state')) 'existing targets untouched'
Assert ($a.Body.telecomProviderSettings.migrationPercentage -eq 5) '5% through FirstNet'
Assert ($a.Summary -match '1 February 2027.*100%') 'the plan tells them to reach 100% before Microsoft retires its SMS'

# --- another provider already configured: refuse
$other = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = $group }); telecomProviderSettings = @{ url = 'https://other.example/api/SendOtp'; appId = $app } }
Assert-Throws { Get-FirstNetActivation -Current $other -AppId $app -EndpointUrl $url -Percent 5 } 'another provider'
$same = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = $group }); telecomProviderSettings = @{ url = $url; appId = $app } }
Assert ((Get-FirstNetActivation -Current $same -AppId $app -EndpointUrl $url -Percent 50).Mode -eq 'existing-targets') 'rerun against our own provider is fine'

# --- expand
$live = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = $group }); telecomProviderSettings = @{ url = $url; appId = $app; isEvaluationModeEnabled = $true; migrationPercentage = 25 } }
Assert-Throws { Get-FirstNetExpansion -Current $off -Percent 50 } 'Run -Activate first'
Assert-Throws { Get-FirstNetExpansion -Current $live } 'Say what to widen'
$e = Get-FirstNetExpansion -Current $live -Percent 100
Assert ($e.telecomProviderSettings.migrationPercentage -eq 100 -and -not $e.telecomProviderSettings.isEvaluationModeEnabled -and -not $e.ContainsKey('includeTargets')) 'percent only'
$e = Get-FirstNetExpansion -Current $live -AllUsers
Assert ($e.includeTargets[0].id -eq 'all_users' -and $e.telecomProviderSettings.migrationPercentage -eq 25) 'all users keeps the percentage'
Assert ($e.includeTargets[0].isUsableForSignIn -eq $false) '-Expand -AllUsers does not switch on SMS sign-in either'

# --- rollback restores exactly the saved state, without read-only fields
$backup = @{
    '@odata.context' = 'x'; id = 'Sms'; state = 'disabled'; excludeTargets = @()
    includeTargets = @(@{ targetType = 'group'; id = 'all_users'; isRegistrationRequired = $false; isUsableForSignIn = $true; '@odata.type' = '#x' })
    telecomProviderSettings = $null
}
$rb = Get-FirstNetRollbackBody $backup
Assert ($rb.state -eq 'disabled' -and $null -eq $rb.telecomProviderSettings) 'state and provider restored'
Assert ($rb.includeTargets[0].Keys.Count -eq 4 -and -not $rb.ContainsKey('id')) 'only writable target fields'
Assert ($rb.'@odata.type' -eq '#microsoft.graph.smsAuthenticationMethodConfiguration' -and (Get-FirstNetBackupChannel $backup) -eq 'Sms') 'a backup from before -Channel restores the SMS policy'

# --- channels: SMS stays the default everywhere
$smsType = '#microsoft.graph.smsAuthenticationMethodConfiguration'
$voiceType = '#microsoft.graph.voiceAuthenticationMethodConfiguration'
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..' 'Enable-FirstNetSms.ps1'), [ref] $null, [ref] $null)
$channelParam = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Channel' }
Assert ($channelParam -and $channelParam.DefaultValue.Value -eq 'Sms') '-Channel defaults to Sms'
Assert ((@(Get-FirstNetChannels) -join ',') -eq 'Sms' -and (@(Get-FirstNetChannels 'Sms') -join ',') -eq 'Sms') 'the default is SMS only'
Assert ((@(Get-FirstNetChannels 'Voice') -join ',') -eq 'Voice') 'Voice is voice only'
Assert ((@(Get-FirstNetChannels 'Both') -join ',') -eq 'Sms,Voice') 'Both is SMS then voice'
Assert ($script:FirstNetChannels.Sms.Uri -cmatch '/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/Sms$') 'SMS policy URI unchanged'
Assert ($script:FirstNetChannels.Voice.Uri -cmatch '/beta/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/voice$') 'voice policy URI'
Assert ((Get-FirstNetActivation -Current $off -AppId $app -EndpointUrl $url -GroupId $group).Body.'@odata.type' -eq $smsType) 'activation without -Channel is SMS'
Assert ((Get-FirstNetExpansion -Current $live -Percent 100).'@odata.type' -eq $smsType) 'expansion without -Channel is SMS'

# --- voice: same telecomProviderSettings, voice odata type, voice targets have no isUsableForSignIn
$a = Get-FirstNetActivation -Channel Voice -Current $off -AppId $app -EndpointUrl $url -GroupId $group
Assert ($a.Mode -eq 'pilot-group' -and $a.Body.'@odata.type' -eq $voiceType -and $a.Body.state -eq 'enabled') 'voice off: enable it'
Assert (@($a.Body.includeTargets).Count -eq 1 -and $a.Body.includeTargets[0].id -eq $group -and -not $a.Body.includeTargets[0].ContainsKey('isUsableForSignIn')) 'voice: pilot group target without isUsableForSignIn'
Assert ($a.Body.includeTargets[0].verificationMode -eq 'voiceOneTimePasscode') 'voice: the pilot group gets one-time passcode calls (voiceApproval never reaches the provider)'
Assert (-not (Get-FirstNetActivation -Current $off -AppId $app -EndpointUrl $url -GroupId $group).Body.includeTargets[0].ContainsKey('verificationMode')) 'SMS targets have no verificationMode'
$p = $a.Body.telecomProviderSettings
Assert ($p.url -eq $url -and $p.appId -eq $app -and $p.migrationPercentage -eq 100 -and -not $p.isEvaluationModeEnabled) 'voice: FirstNet endpoint, live, 100%'
Assert ($a.Summary -match 'voice' -and $a.Summary -cnotmatch 'SMS') 'voice summary does not talk about SMS'
Assert ((Get-FirstNetActivation -Channel Voice -Current $off -AppId $app -EndpointUrl $url -GroupId $group -Evaluate).Body.telecomProviderSettings.isEvaluationModeEnabled) 'voice: -Evaluate sets evaluation mode'
Assert-Throws { Get-FirstNetActivation -Channel Voice -Current $inUse -AppId $app -EndpointUrl $url -GroupId $group } 'switch voice off for everyone else.*-Percent'
$a = Get-FirstNetActivation -Channel Voice -Current $inUse -AppId $app -EndpointUrl $url -Percent 5
Assert ($a.Mode -eq 'existing-targets' -and $a.Body.telecomProviderSettings.migrationPercentage -eq 5) 'voice in use: 5%'
Assert (@($a.Body.includeTargets).Count -eq 1 -and $a.Body.includeTargets[0].id -eq 'all_users' -and $a.Body.includeTargets[0].verificationMode -eq 'voiceOneTimePasscode') 'voice in use: same users, switched to one-time passcode calls'
Assert ($a.Summary -match 'reads out a code') 'voice in use: the plan says the call changes'
$inUseOtp = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users'; verificationMode = 'voiceOneTimePasscode' }); telecomProviderSettings = $null }
Assert (-not (Get-FirstNetActivation -Channel Voice -Current $inUseOtp -AppId $app -EndpointUrl $url -Percent 5).Body.ContainsKey('includeTargets')) 'voice in use with passcode calls already: targets untouched'
Assert ($a.Summary -match 'voice calls, which it retires on 1 February 2027' -and $a.Summary -cnotmatch 'SMS') 'voice plan names the retirement of Microsoft''s voice calls'
Assert-Throws { Get-FirstNetActivation -Channel Voice -Current $other -AppId $app -EndpointUrl $url -Percent 5 } '^Voice is already routed to another provider'
Assert-Throws { Get-FirstNetExpansion -Channel Voice -Current $off -Percent 50 } 'not active for voice.*-Activate -Channel Voice first'
$e = Get-FirstNetExpansion -Channel Voice -Current $live -Percent 100 -AllUsers
Assert ($e.'@odata.type' -eq $voiceType -and $e.telecomProviderSettings.migrationPercentage -eq 100 -and -not $e.telecomProviderSettings.isEvaluationModeEnabled) 'voice expand to 100%'
Assert ($e.includeTargets[0].id -eq 'all_users' -and -not $e.includeTargets[0].ContainsKey('isUsableForSignIn') -and $e.includeTargets[0].verificationMode -eq 'voiceOneTimePasscode') 'voice all users target, passcode calls'
$liveApproval = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = $group; isRegistrationRequired = $false; verificationMode = 'voiceApproval' }); telecomProviderSettings = @{ url = $url; appId = $app; isEvaluationModeEnabled = $false; migrationPercentage = 100 } }
$e = Get-FirstNetExpansion -Channel Voice -Current $liveApproval -Percent 100
Assert ($e.includeTargets[0].id -eq $group -and $e.includeTargets[0].verificationMode -eq 'voiceOneTimePasscode' -and -not $e.ContainsKey('state')) 'voice expand fixes a voiceApproval pilot group (set up before 30 Nov 2026)'

# --- voice rollback: the backup says which policy it is
$voiceBackup = @{
    '@odata.context' = 'x'; '@odata.type' = $voiceType; id = 'Voice'; state = 'enabled'; isOfficePhoneAllowed = $false
    includeTargets = @(@{ targetType = 'group'; id = 'all_users'; isRegistrationRequired = $false; '@odata.type' = '#x' })
    telecomProviderSettings = $null
}
Assert ((Get-FirstNetBackupChannel $voiceBackup) -eq 'Voice') 'voice backup detected by odata type'
Assert ((Get-FirstNetBackupChannel @{ id = 'Voice'; state = 'enabled' }) -eq 'Voice') 'voice backup detected by id'
$rb = Get-FirstNetRollbackBody $voiceBackup
Assert ($rb.'@odata.type' -eq $voiceType -and $rb.state -eq 'enabled' -and -not $rb.ContainsKey('isOfficePhoneAllowed')) 'voice rollback body'
Assert ($rb.includeTargets[0].Keys.Count -eq 3) 'voice rollback keeps only the target''s own fields'
$voiceBackup.includeTargets[0].verificationMode = 'voiceApproval'
Assert ((Get-FirstNetRollbackBody $voiceBackup).includeTargets[0].verificationMode -eq 'voiceApproval') 'voice rollback restores the verification mode'
Assert-Throws { Get-FirstNetBackupChannel @{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethodConfiguration' } } 'not an SMS or voice policy'

# --- -MicrosoftCodes: the same people keep the method, with Microsoft's codes (a gap between a pilot and going live)
$pilotLive = @{ state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = $group; isRegistrationRequired = $false; isUsableForSignIn = $false })
    telecomProviderSettings = @{ url = $url; appId = $app; isEvaluationModeEnabled = $false; migrationPercentage = 100 } }
$m = Get-FirstNetMicrosoftCodes -Current $pilotLive -EndpointUrl $url
Assert ($m.Body.'@odata.type' -eq $smsType -and $m.Body.ContainsKey('telecomProviderSettings') -and $null -eq $m.Body.telecomProviderSettings) 'only the provider is taken off'
Assert (-not $m.Body.ContainsKey('state') -and -not $m.Body.ContainsKey('includeTargets')) 'state and targets are left alone, so the pilot group keeps SMS'
Assert (($m.Body | ConvertTo-Json -Depth 5) -match '"telecomProviderSettings":\s*null') 'the PATCH sends telecomProviderSettings null'
Assert ($m.Summary -match "group $group" -and $m.Summary -match '1 February 2027') 'the plan names who keeps it and the retirement date'
$m = Get-FirstNetMicrosoftCodes -Channel Voice -Current $pilotLive -EndpointUrl $url
Assert ($m.Body.'@odata.type' -eq $voiceType -and $m.Summary -match 'voice calls' -and $m.Summary -cnotmatch 'SMS') 'voice: voice odata type and wording'
Assert ((Get-FirstNetMicrosoftCodes -Current $off -EndpointUrl $url).ContainsKey('Skip')) 'a method that is off: nothing to change'
Assert ((Get-FirstNetMicrosoftCodes -Current $inUse -EndpointUrl $url).Skip -match 'already come from Microsoft') 'already Microsoft: nothing to change'
Assert ((Get-FirstNetMicrosoftCodes -Current $other -EndpointUrl $url).Skip -match 'another provider') 'another provider is left alone'
$afterMicrosoft = @{ state = 'enabled'; includeTargets = $pilotLive.includeTargets; telecomProviderSettings = $null }
Assert-Throws { Get-FirstNetExpansion -Current $afterMicrosoft -Percent 100 } 'come from Microsoft now.*-Activate -Percent 100'
$back = Get-FirstNetActivation -Current $afterMicrosoft -AppId $app -EndpointUrl $url -Percent 100
Assert ($back.Mode -eq 'existing-targets' -and -not $back.Body.ContainsKey('includeTargets') -and $back.Body.telecomProviderSettings.migrationPercentage -eq 100) 'switching back with -Activate -Percent 100 keeps the pilot group'
$microsoftParam = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'MicrosoftCodes' }
Assert ($microsoftParam) '-MicrosoftCodes exists'
Assert (@($channelParam.Attributes | Where-Object { $_.TypeName.Name -eq 'Parameter' -and ($_.NamedArguments | Where-Object { $_.ArgumentName -eq 'ParameterSetName' -and $_.Argument.Value -eq 'Microsoft' }) }).Count -eq 1) '-Channel works with -MicrosoftCodes'

# --- an empty pilot group: ask who to start with instead of stopping (1 Dec 2026: a new tenant needed a third run)
Assert ((@(ConvertFrom-FirstNetUserList ' a@contoso.com, b@contoso.com;c@contoso.com  A@contoso.com ') -join '|') -eq 'a@contoso.com|b@contoso.com|c@contoso.com') 'typed addresses: commas, semicolons or spaces, each once'
Assert (@(ConvertFrom-FirstNetUserList '').Count -eq 0 -and @(ConvertFrom-FirstNetUserList ' , ').Count -eq 0 -and @(ConvertFrom-FirstNetUserList $null).Count -eq 0) 'nothing typed is no users'
$directory = @{ 'lindiwe@contoso.com' = 'u1'; 'pieter@contoso.com' = 'u2' }
$script:added = @()
$addFake = { param($users) foreach ($u in $users) { if ($directory.ContainsKey($u)) { $script:added += $u; $u } } }
$pilot = { param([string[]] $Answers, [string[]] $Members, [bool] $Interactive = $true)
    $script:answers = [System.Collections.Generic.Queue[string]]::new([string[]]@($Answers)); $script:asked = 0; $script:added = @()
    Complete-FirstNetPilotGroup -GroupName 'FirstNet-SMS-Pilot' -Members $Members -What 'SMS and voice' -Interactive $Interactive `
        -Ask { $script:asked++; if ($script:answers.Count) { $script:answers.Dequeue() } else { '' } } -AddUsers $addFake 6>$null
}
$m = @(& $pilot -Members @('existing@contoso.com') -Answers @('lindiwe@contoso.com'))
Assert (($m -join ',') -eq 'existing@contoso.com' -and $script:asked -eq 0) 'a group with members: nobody is asked'
$m = @(& $pilot -Answers @('lindiwe@contoso.com, nobody@contoso.com,pieter@contoso.com'))
Assert (($m -join ',') -eq 'lindiwe@contoso.com,pieter@contoso.com' -and $script:asked -eq 1) 'empty group: the users found are added, the rest skipped, and it carries on'
Assert (($script:added -join ',') -eq 'lindiwe@contoso.com,pieter@contoso.com') 'only found users are added'
$m = @(& $pilot -Answers @('nobody@contoso.com', 'pieter@contoso.com'))
Assert (($m -join ',') -eq 'pieter@contoso.com' -and $script:asked -eq 2) 'nobody found: it asks again'
Assert-Throws { & $pilot -Answers @('') } 'pilot group FirstNet-SMS-Pilot has no members.*-PilotUsers'
Assert-Throws { & $pilot -Answers @('nobody@contoso.com', '') } 'has no members'
Assert-Throws { & $pilot -Answers @('x@contoso.com', 'y@contoso.com', 'z@contoso.com', 'lindiwe@contoso.com') } 'has no members'
Assert ($script:asked -eq 3) 'it gives up after three tries'
Assert-Throws { & $pilot -Answers @('lindiwe@contoso.com') -Interactive $false } 'has no members.*-PilotUsers user@yourdomain\) and rerun'
Assert ($script:asked -eq 0) 'not interactive: no prompt, it stops as before'
Assert ((Test-FirstNetInteractive) -is [bool]) 'interactive check returns a yes or no'

# --- the first run ends with numbered next steps
$steps = @(Get-FirstNetNextSteps) -join "`n"
Assert ($steps -match '1\. Email the setup code' -and $steps -match '2\. FirstNet .*emails you when it is approved' -and $steps -match '3\. Then') 'next steps are numbered: email, approval, activate'
Assert ($steps -match '\./Enable-FirstNetSms\.ps1 -Activate -Channel Both' -and $steps -match 'asks who to start with') 'next steps give the activate command and say it asks who to start with'
Assert ($steps -match 'those people only' -and $steps -match 'FirstNet-SMS-Pilot' -and $steps -match 'later get it too.*\n.*no need to run the script again') 'next steps: only the pilot group, and later members need no rerun'
Assert ((@(Get-FirstNetNextSteps -PilotGroup 'MFA-Pilot') -join ' ') -match 'the group MFA-Pilot') 'next steps name a custom pilot group'

Write-Host 'FirstNet enablement tests passed.' -ForegroundColor Green
