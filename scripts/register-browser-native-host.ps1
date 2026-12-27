[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'Remove', 'Check')]
    [string]$Action,

    [Parameter(Mandatory)]
    [ValidateSet('Chrome', 'Edge', 'Yandex', 'ChromeAndYandex', 'All')]
    [string]$Browser
)

$ErrorActionPreference = 'Stop'

function Assert-NoReparsePoint([string]$Path) {
    while ($Path) {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Registration cannot use a link or junction: $Path"
        }
        $Path = [IO.Path]::GetDirectoryName($Path)
    }
}

$installRoot = [IO.Path]::GetDirectoryName($PSScriptRoot)
$hostPath = Join-Path $installRoot 'nrr-browser-native-host.exe'
$idPath = Join-Path $PSScriptRoot 'chromium-id.txt'
Assert-NoReparsePoint $idPath
$extensionId = [IO.File]::ReadAllText($idPath).Trim()
if ($extensionId -cnotmatch '^[a-p]{32}$') { throw 'Invalid packaged extension ID.' }

$localData = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ($localData -notmatch '^[a-z]:\\') { throw 'A local user profile is required.' }
$hostName = 'netrulerouter.chromium.v1'
$manifestPath = Join-Path $localData "NetRuleRouter\NativeMessagingHosts\$hostName.json"
$manifestFolder = [IO.Path]::GetDirectoryName($manifestPath)
$ownerValue = 'NetRuleRouterInstallPath'
$branches = [ordered]@{
    Chrome = 'Software\Google\Chrome'
    Edge = 'Software\Microsoft\Edge'
    Yandex = 'Software\Yandex\YandexBrowser'
    Chromium = 'Software\Chromium' # Fallback only. Never register here.
}
$selected = @($branches.Keys | Where-Object {
    $_ -ne 'Chromium' -and ($Browser -eq 'All' -or $Browser -eq $_ -or
        ($Browser -eq 'ChromeAndYandex' -and $_ -in 'Chrome', 'Yandex'))
})
$manifest = [ordered]@{
    name = $hostName
    description = 'NetRuleRouter browser diagnostic host'
    path = $hostPath
    type = 'stdio'
    allowed_origins = @("chrome-extension://$extensionId/")
} | ConvertTo-Json -Compress
$bytes = [Text.Encoding]::UTF8.GetBytes($manifest)

function Test-NrrManifest {
    Assert-NoReparsePoint $manifestPath
    $item = Get-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
    if (!$item) { return $false }
    if ($item.PSIsContainer -or $item.Length -ne $bytes.Length -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($manifestPath)) -cne [Convert]::ToBase64String($bytes)) {
        throw 'The existing manifest belongs to another installation or has been modified.'
    }
    return $true
}

function Test-NrrRegistration($Root, [string]$Path, [bool]$Allowed) {
    $key = $Root.OpenSubKey($Path)
    if (!$key) { return $false }
    try {
        $names = $key.GetValueNames()
        if (!$Allowed -or $key.SubKeyCount -or $names.Length -ne 2 -or '' -notin $names -or $ownerValue -notin $names -or
            $key.GetValueKind('') -ne 'String' -or $key.GetValueKind($ownerValue) -ne 'String' -or
            $key.GetValue('') -cne $manifestPath -or $key.GetValue($ownerValue) -cne $installRoot) {
            throw "Conflicting or modified native host registration: $Path"
        }
        return $true
    } finally { $key.Dispose() }
}

function New-NrrRegistration($Root, [string]$Path) {
    if (Test-NrrRegistration $Root $Path $true) { throw "Registration appeared during installation: $Path" }
    $key = $Root.CreateSubKey($Path)
    try {
        if ($key.ValueCount -or $key.SubKeyCount) { throw "Registration appeared during installation: $Path" }
        try {
            $key.SetValue($ownerValue, $installRoot, 'String')
            $key.SetValue('', $manifestPath, 'String')
        } catch {
            if (!$key.SubKeyCount -and !$key.ValueCount) { $Root.DeleteSubKey($Path) }
            elseif (!$key.SubKeyCount -and $key.ValueCount -eq 1 -and $key.GetValue($ownerValue) -ceq $installRoot) {
                $Root.DeleteSubKey($Path)
            }
            throw
        }
    } finally { $key.Dispose() }
}

if ($Action -ne 'Check' -and !$PSCmdlet.ShouldProcess("$Browser for the current Windows user", "$Action $hostName")) { return }

$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$mutex = [Threading.Mutex]::new($false, "Global\NetRuleRouter.ChromiumNativeHost.$sid")
$locked = $false
$roots = @()
try {
    try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(5)) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'Another registration is in progress.' }

    if ($Action -ne 'Remove') {
        Assert-NoReparsePoint $hostPath
        if (!(Test-Path -LiteralPath $hostPath -PathType Leaf)) { throw 'The packaged NetRuleRouter native host is missing.' }
    }
    $hasManifest = Test-NrrManifest
    $registered = @{}
    $existing = @()
    # Read every candidate before writing. Browser fallback makes a conflicting
    # registration significant even when only one browser was requested.
    $views = if ([Environment]::Is64BitOperatingSystem) { 'Registry64', 'Registry32' } else { 'Registry32' }
    foreach ($view in $views) {
        foreach ($hive in 'CurrentUser', 'LocalMachine') {
            $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            $roots += $root
            foreach ($target in $branches.Keys) {
                $path = "$($branches[$target])\NativeMessagingHosts\$hostName"
                $allowed = $hive -eq 'CurrentUser' -and $target -ne 'Chromium'
                if (Test-NrrRegistration $root $path $allowed) {
                    $registered[$target] = $true
                    $existing += [pscustomobject]@{ Root = $root; Path = $path; Browser = $target }
                }
            }
        }
    }
    if ($hasManifest -and !$registered.Count) { throw 'The existing manifest has no matching registration.' }
    if (!$hasManifest -and $registered.Count -and $Action -ne 'Remove') { throw 'The registered manifest is missing.' }
    # Yandex Browser 26.11 on Windows did not resolve its own entry alone.
    # Sharing the Chrome entry must be an explicit choice of the caller.
    if ($Action -eq 'Install' -and 'Yandex' -in $selected -and 'Chrome' -notin $selected -and !$registered.Chrome) {
        throw 'Yandex Browser requires the shared Chrome registration. Choose -Browser ChromeAndYandex or All to allow it.'
    }
    if ($Action -eq 'Remove' -and 'Chrome' -in $selected -and 'Yandex' -notin $selected -and $registered.Yandex) {
        throw 'Yandex Browser still needs this Chrome entry. Choose -Browser ChromeAndYandex to remove both.'
    }
    if ($Action -eq 'Check') {
        if ('Yandex' -in $selected -and $registered.Yandex -and !$registered.Chrome) {
            throw 'Yandex Browser has no shared Chrome registration. Repair with -Action Install -Browser ChromeAndYandex.'
        }
        foreach ($target in $selected) {
            if ($registered[$target]) { "$target registered" }
            elseif ($target -in 'Edge', 'Yandex' -and $registered.Chrome) { "$target absent (shared Chrome entry available)" }
            else { "$target absent" }
        }
        return
    }

    $changed = @()
    $createdManifest = $false
    try {
        if ($Action -eq 'Install') {
            if (!$hasManifest) {
                $null = [IO.Directory]::CreateDirectory($manifestFolder)
                Assert-NoReparsePoint $manifestPath
                $file = [IO.File]::Open($manifestPath, 'CreateNew', 'Write', 'None')
                try { $file.Write($bytes, 0, $bytes.Length) }
                catch { $file.Dispose(); [IO.File]::Delete($manifestPath); throw }
                finally { $file.Dispose() }
                $createdManifest = $true
            }
            foreach ($target in $selected) {
                if ($registered[$target]) { continue }
                $path = "$($branches[$target])\NativeMessagingHosts\$hostName"
                New-NrrRegistration $roots[0] $path
                $changed += [pscustomobject]@{ Root = $roots[0]; Path = $path }
            }
        } else {
            foreach ($entry in $existing) {
                # Both views may expose the very same HKCU key.
                if ($entry.Browser -in $selected -and (Test-NrrRegistration $entry.Root $entry.Path $true)) {
                    $entry.Root.DeleteSubKey($entry.Path)
                    $changed += $entry
                }
            }
            if ($hasManifest -and !($registered.Keys | Where-Object { $_ -notin $selected }) -and (Test-NrrManifest)) {
                [IO.File]::Delete($manifestPath)
            }
        }
    } catch {
        $original = $_
        $failures = @()
        foreach ($entry in $changed) {
            try {
                if ($Action -eq 'Remove') { New-NrrRegistration $entry.Root $entry.Path }
                elseif (Test-NrrRegistration $entry.Root $entry.Path $true) { $entry.Root.DeleteSubKey($entry.Path) }
            } catch { $failures += $_.Exception.Message }
        }
        if ($failures.Count) { throw "Registration rollback incomplete: $($failures -join ', '). Original error: $original" }
        if ($createdManifest -and (Test-NrrManifest)) { [IO.File]::Delete($manifestPath) }
        throw $original
    }
} finally {
    foreach ($root in $roots) { $root.Dispose() }
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
