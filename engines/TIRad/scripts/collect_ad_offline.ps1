<#
.SYNOPSIS
  TIRad v1.0.0 Read-Only Offline Active Directory Snapshot Collector (.NET ADSI).
.DESCRIPTION
  Collects read-only directory posture metadata (domain/forest levels, policy,
  users/SPNs/etypes/inactivity/gMSA flags, computers, privileged group rosters,
  krbtgt age, MachineAccountQuota, AD Recycle Bin, Protected Users count, Auth
  Policy Silos count, trusts, GPO metadata, ADCS templates & CAs, and LAPS
  schema presence flags) WITHOUT RSAT, credential extraction, password/LAPS
  value reads, ticket requests, DCSync, or coercion. Records permission/query
  errors explicitly in `collection_errors` and emits a companion `.sha256` file.
#>
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ".\ad_snapshot.json"
)

$ErrorActionPreference = 'Stop'
$collectionErrors = New-Object System.Collections.Generic.List[string]
$nowUtc = (Get-Date).ToUniversalTime()

function Add-CollectionError([string]$Stage, [string]$Message) {
    $collectionErrors.Add("${Stage}: $Message")
}

try {
    $rootDse   = [ADSI]'LDAP://RootDSE'
    $defaultNc = [string]$rootDse.defaultNamingContext
    $configNc  = [string]$rootDse.configurationNamingContext
    $schemaNc  = [string]$rootDse.schemaNamingContext
    $dnsHost   = [string]$rootDse.dnsHostName
} catch {
    Write-Error "Unable to bind to LDAP://RootDSE (must run on a domain-joined Windows host): $($_.Exception.Message)"
    exit 2
}
if (-not $defaultNc) {
    Write-Error "LDAP://RootDSE returned empty defaultNamingContext."
    exit 2
}

$domainEntry = [ADSI]("LDAP://$defaultNc")
$minLen  = if ($domainEntry.minPwdLength.Count -gt 0) { [int]$domainEntry.minPwdLength[0] } else { 0 }
$lockout = if ($domainEntry.lockoutThreshold.Count -gt 0) { [int]$domainEntry.lockoutThreshold[0] } else { 0 }
$maq     = if ($domainEntry.'ms-DS-MachineAccountQuota'.Count -gt 0) { [int]$domainEntry.'ms-DS-MachineAccountQuota'[0] } else { $null }
$domFunc = if ($rootDse.domainFunctionality.Count -gt 0) { [string]$rootDse.domainFunctionality[0] } else { "" }
$forFunc = if ($rootDse.forestFunctionality.Count -gt 0) { [string]$rootDse.forestFunctionality[0] } else { "" }

# AD Recycle Bin presence (metadata only)
$recycleBinEnabled = $false
try {
    $rbEntry = [ADSI]("LDAP://CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$configNc")
    if ($rbEntry.Path -and $rbEntry.'msDS-EnabledFeatureBL'.Count -gt 0) { $recycleBinEnabled = $true }
} catch { Add-CollectionError 'recycle_bin' $_.Exception.Message }

# Protected Users member count
$protectedUsersCount = 0
try {
    $puSearcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
    $puSearcher.Filter = '(&(objectCategory=group)(cn=Protected Users))'
    [void]$puSearcher.PropertiesToLoad.Add('member')
    $puRes = $puSearcher.FindOne()
    if ($puRes -and $puRes.Properties['member']) { $protectedUsersCount = $puRes.Properties['member'].Count }
} catch { Add-CollectionError 'protected_users' $_.Exception.Message }

# Privileged group membership rosters (DNs/names only, zero secrets)
$privilegedGroups = @{}
foreach ($grpName in @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators')) {
    try {
        $gs = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
        $gs.Filter = "(&(objectCategory=group)(cn=$grpName))"
        [void]$gs.PropertiesToLoad.Add('member')
        $gres = $gs.FindOne()
        if ($gres -and $gres.Properties['member']) {
            $privilegedGroups[$grpName] = @($gres.Properties['member'] | ForEach-Object { [string]$_ })
        }
    } catch { Add-CollectionError "priv_group_$grpName" $_.Exception.Message }
}

# Authentication Policy Silos count (metadata only)
$authSiloCount = 0
try {
    $siloBase = [ADSI]("LDAP://CN=AuthN Policy Silos,CN=AuthN Policy Configuration,CN=Services,$configNc")
    if ($siloBase.Path) {
        $siloSearcher = New-Object System.DirectoryServices.DirectorySearcher($siloBase)
        $siloSearcher.Filter = '(objectClass=msDS-AuthNPolicySilo)'
        [void]$siloSearcher.PropertiesToLoad.Add('cn')
        $authSiloCount = $siloSearcher.FindAll().Count
    }
} catch { Add-CollectionError 'auth_policy_silos' $_.Exception.Message }

# LAPS schema presence flags ONLY (NEVER reads password attribute values!)
$hasLegacyLapsSchema = $false
$hasWindowsLapsSchema = $false
try {
    if ($schemaNc) {
        $schEntry = [ADSI]("LDAP://$schemaNc")
        $schSearcher = New-Object System.DirectoryServices.DirectorySearcher($schEntry)
        $schSearcher.Filter = '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))'
        [void]$schSearcher.PropertiesToLoad.Add('lDAPDisplayName')
        foreach ($sa in $schSearcher.FindAll()) {
            $dn = ([string]$sa.Properties['ldapdisplayname'][0]).ToLower()
            if ($dn -eq 'ms-mcs-admpwd') { $hasLegacyLapsSchema = $true }
            if ($dn -eq 'mslaps-password') { $hasWindowsLapsSchema = $true }
        }
    }
} catch { Add-CollectionError 'laps_schema' $_.Exception.Message }

# Users & gMSA metadata (zero secrets read)
$users = @()
$krbtgtAge = $null
try {
    $userSearcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
    $userSearcher.PageSize = 500
    $userSearcher.Filter = '(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount))'
    [void]$userSearcher.PropertiesToLoad.AddRange(@(
        'samaccountname','objectclass','useraccountcontrol','serviceprincipalname',
        'admincount','msds-supportedencryptiontypes','pwdlastset','lastlogontimestamp','sidhistory'
    ))
    foreach ($r in $userSearcher.FindAll()) {
        $sam = [string]$r.Properties['samaccountname'][0]
        $uac = if ($r.Properties['useraccountcontrol'].Count -gt 0) { [int]$r.Properties['useraccountcontrol'][0] } else { 0 }
        if ($sam.ToLower() -eq 'krbtgt' -and $r.Properties['pwdlastset'].Count -gt 0) {
            $ft = [int64]$r.Properties['pwdlastset'][0]
            if ($ft -gt 0) { $krbtgtAge = [int]($nowUtc - [DateTime]::FromFileTimeUtc($ft)).TotalDays }
        }
        $inactiveDays = $null
        if ($r.Properties['lastlogontimestamp'].Count -gt 0) {
            $llt = [int64]$r.Properties['lastlogontimestamp'][0]
            if ($llt -gt 0) { $inactiveDays = [int]($nowUtc - [DateTime]::FromFileTimeUtc($llt)).TotalDays }
        }
        $classes = @($r.Properties['objectclass'] | ForEach-Object { ([string]$_).ToLower() })
        $users += [PSCustomObject]@{
            sam_account_name           = $sam
            enabled                    = (-not [bool]($uac -band 2))
            is_gmsa                    = ($classes -contains 'msds-groupmanagedserviceaccount')
            user_account_control       = $uac
            dont_req_preauth           = [bool]($uac -band 4194304)
            service_principal_names    = @($r.Properties['serviceprincipalname'] | ForEach-Object { [string]$_ })
            admin_count                = if ($r.Properties['admincount'].Count -gt 0) { [int]$r.Properties['admincount'][0] } else { 0 }
            supported_encryption_types = if ($r.Properties['msds-supportedencryptiontypes'].Count -gt 0) { [int]$r.Properties['msds-supportedencryptiontypes'][0] } else { 0 }
            password_never_expires     = [bool]($uac -band 65536)
            inactive_days              = $inactiveDays
            sid_history                = @($r.Properties['sidhistory'] | ForEach-Object { [string]$_.Length + 'B-SID' })
        }
    }
} catch { Add-CollectionError 'users' $_.Exception.Message }

# Computers inventory metadata (zero secrets read)
$computers = @()
try {
    $compSearcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
    $compSearcher.PageSize = 500
    $compSearcher.Filter = '(objectCategory=computer)'
    [void]$compSearcher.PropertiesToLoad.AddRange(@(
        'samaccountname','dnshostname','operatingsystem','useraccountcontrol','lastlogontimestamp'
    ))
    foreach ($c in $compSearcher.FindAll()) {
        $uac = if ($c.Properties['useraccountcontrol'].Count -gt 0) { [int]$c.Properties['useraccountcontrol'][0] } else { 0 }
        $inactiveDays = $null
        if ($c.Properties['lastlogontimestamp'].Count -gt 0) {
            $llt = [int64]$c.Properties['lastlogontimestamp'][0]
            if ($llt -gt 0) { $inactiveDays = [int]($nowUtc - [DateTime]::FromFileTimeUtc($llt)).TotalDays }
        }
        $computers += [PSCustomObject]@{
            name                     = [string]$c.Properties['samaccountname'][0]
            dns_hostname             = [string]$c.Properties['dnshostname'][0]
            operating_system         = [string]$c.Properties['operatingsystem'][0]
            enabled                  = (-not [bool]($uac -band 2))
            is_dc                    = [bool]($uac -band 8192)
            unconstrained_delegation = [bool]($uac -band 524288)
            inactive_days            = $inactiveDays
        }
    }
} catch { Add-CollectionError 'computers' $_.Exception.Message }

# Domain Trusts metadata
$trusts = @()
try {
    $trSearcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
    $trSearcher.Filter = '(objectClass=trustedDomain)'
    [void]$trSearcher.PropertiesToLoad.AddRange(@('trustpartner','trustdirection','trustattributes'))
    foreach ($tr in $trSearcher.FindAll()) {
        $attr = if ($tr.Properties['trustattributes'].Count -gt 0) { [int]$tr.Properties['trustattributes'][0] } else { 0 }
        $dirCode = if ($tr.Properties['trustdirection'].Count -gt 0) { [int]$tr.Properties['trustdirection'][0] } else { 0 }
        $dirName = switch ($dirCode) { 1 { 'inbound' } 2 { 'outbound' } 3 { 'bidirectional' } default { 'unknown' } }
        $trusts += [PSCustomObject]@{
            partner               = [string]$tr.Properties['trustpartner'][0]
            direction             = $dirName
            sid_filtering_enabled = [bool]($attr -band 4)
            selective_auth        = [bool]($attr -band 16)
        }
    }
} catch { Add-CollectionError 'trusts' $_.Exception.Message }

# GPO metadata ONLY
$gpos = @()
try {
    $gpoBase = [ADSI]("LDAP://CN=Policies,CN=System,$defaultNc")
    if ($gpoBase.Path) {
        $gpoSearcher = New-Object System.DirectoryServices.DirectorySearcher($gpoBase)
        $gpoSearcher.PageSize = 200
        $gpoSearcher.Filter = '(objectClass=groupPolicyContainer)'
        [void]$gpoSearcher.PropertiesToLoad.AddRange(@('displayname','gpcfilesyspath','flags','name'))
        foreach ($gp in $gpoSearcher.FindAll()) {
            $gpos += [PSCustomObject]@{
                name        = [string]$gp.Properties['displayname'][0]
                guid        = [string]$gp.Properties['name'][0]
                sysvol_path = [string]$gp.Properties['gpcfilesyspath'][0]
                flags       = if ($gp.Properties['flags'].Count -gt 0) { [int]$gp.Properties['flags'][0] } else { 0 }
            }
        }
    }
} catch { Add-CollectionError 'gpos' $_.Exception.Message }

# ADCS Certificate Templates & Enterprise CAs (metadata only)
$templates = @()
$cas = @()
try {
    $tplBase = [ADSI]("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNc")
    if ($tplBase.Path) {
        $tplSearcher = New-Object System.DirectoryServices.DirectorySearcher($tplBase)
        $tplSearcher.Filter = '(objectClass=pKICertificateTemplate)'
        [void]$tplSearcher.PropertiesToLoad.AddRange(@(
            'cn','mspki-certificate-name-flag','mspki-enrollment-flag',
            'pkiextendedkeyusage','mspki-ra-signature','mspki-template-schema-version'
        ))
        foreach ($t in $tplSearcher.FindAll()) {
            $templates += [PSCustomObject]@{
                name                           = [string]$t.Properties['cn'][0]
                certificate_name_flag          = if ($t.Properties['mspki-certificate-name-flag'].Count -gt 0) { [int]$t.Properties['mspki-certificate-name-flag'][0] } else { 0 }
                enrollment_flag                = if ($t.Properties['mspki-enrollment-flag'].Count -gt 0) { [int]$t.Properties['mspki-enrollment-flag'][0] } else { 0 }
                authorized_signatures_required = if ($t.Properties['mspki-ra-signature'].Count -gt 0) { [int]$t.Properties['mspki-ra-signature'][0] } else { 0 }
                schema_version                 = if ($t.Properties['mspki-template-schema-version'].Count -gt 0) { [int]$t.Properties['mspki-template-schema-version'][0] } else { 2 }
                ekus                           = @($t.Properties['pkiextendedkeyusage'] | ForEach-Object { [string]$_ })
            }
        }
    }
} catch { Add-CollectionError 'adcs_templates' $_.Exception.Message }

try {
    $caBase = [ADSI]("LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNc")
    if ($caBase.Path) {
        $caSearcher = New-Object System.DirectoryServices.DirectorySearcher($caBase)
        $caSearcher.Filter = '(objectClass=pKIEnrollmentService)'
        [void]$caSearcher.PropertiesToLoad.AddRange(@('cn','dnshostname'))
        foreach ($c in $caSearcher.FindAll()) {
            $cas += [PSCustomObject]@{
                name     = [string]$c.Properties['cn'][0]
                hostname = [string]$c.Properties['dnshostname'][0]
            }
        }
    }
} catch { Add-CollectionError 'adcs_cas' $_.Exception.Message }

$snapshot = [PSCustomObject]@{
    schema_version           = 'tirad.ad_snapshot.v1.1'
    domain                   = $defaultNc -replace 'DC=','' -replace ',','.'
    collected_utc            = $nowUtc.ToString('o')
    domain_functional_level  = $domFunc
    forest_functional_level  = $forFunc
    domain_controllers       = @($dnsHost)
    machine_account_quota    = $maq
    krbtgt_password_age_days = $krbtgtAge
    recycle_bin_enabled      = $recycleBinEnabled
    protected_users_count    = $protectedUsersCount
    auth_policy_silos_count  = $authSiloCount
    password_policy          = [PSCustomObject]@{ min_length = $minLen; lockout_threshold = $lockout }
    privileged_groups        = $privilegedGroups
    laps                     = [PSCustomObject]@{
        windows_laps_schema_present = $hasWindowsLapsSchema
        legacy_laps_schema_present  = $hasLegacyLapsSchema
        passwords_collected         = $false
    }
    users                    = $users
    computers                = $computers
    trusts                   = $trusts
    gpos                     = $gpos
    adcs                     = [PSCustomObject]@{
        certificate_templates   = $templates
        certificate_authorities = $cas
    }
    collection_errors        = @($collectionErrors)
}

$snapshot | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
$fileHash = (Get-FileHash -Path $OutputPath -Algorithm SHA256).Hash.ToLower()
"$fileHash  $(Split-Path -Leaf $OutputPath)" | Set-Content -Path "$OutputPath.sha256" -Encoding ASCII
Write-Output "Wrote read-only AD snapshot to $OutputPath (sha256=$fileHash, errors=$($collectionErrors.Count))"
