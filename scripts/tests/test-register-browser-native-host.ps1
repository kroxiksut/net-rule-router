# Windows PowerShell 5.1. Run in a fresh process. The script under test only
# sees in-memory registry keys and a disposable package and LocalAppData.
[CmdletBinding()]
param([string]$RegistrationScript = (Join-Path $PSScriptRoot '..\register-browser-native-host.ps1'))
$ErrorActionPreference = 'Stop'

class TestNativeKey {
    [hashtable]$Values = @{}
    [int]$SubKeyCount
    [int]$ValueCount
    [string[]]GetValueNames() { return [string[]]@($this.Values.Keys) }
    [string]GetValueKind([string]$name) { return 'String' }
    [object]GetValue([string]$name) { return $this.Values[$name] }
    [void]SetValue([string]$name, [string]$value, [string]$kind) {
        $this.Values[$name] = $value
        $this.ValueCount = $this.Values.Count
    }
    [void]Dispose() {}
}
class TestNativeRegistry {
    static [hashtable]$Keys = @{}
    static [string]$Fail = ''
    [string]$Prefix
    static [TestNativeRegistry]OpenBaseKey([string]$hive, [string]$view) {
        $root = [TestNativeRegistry]::new()
        $root.Prefix = "$hive/$view/"
        return $root
    }
    [TestNativeKey]OpenSubKey([string]$path) { return [TestNativeRegistry]::Keys[$this.Prefix + $path] }
    [void]BeforeWrite([string]$action, [string]$path) {
        if ($this.Prefix -notlike 'CurrentUser/*') { throw 'Unexpected machine-wide write' }
        if ([TestNativeRegistry]::Fail -eq "$action/$path") {
            [TestNativeRegistry]::Fail = ''
            throw 'Simulated registry error'
        }
    }
    [TestNativeKey]CreateSubKey([string]$path) {
        $this.BeforeWrite('create', $path)
        if (!$this.OpenSubKey($path)) { [TestNativeRegistry]::Keys[$this.Prefix + $path] = [TestNativeKey]::new() }
        return $this.OpenSubKey($path)
    }
    [void]DeleteSubKey([string]$path) {
        $this.BeforeWrite('delete', $path)
        [TestNativeRegistry]::Keys.Remove($this.Prefix + $path)
    }
    [void]Dispose() {}
}

function Assert-Test($Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}
function Assert-Refused([scriptblock]$Operation) {
    try { & $Operation } catch { return }
    throw "Operation should have refused: $Operation"
}

$source = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $RegistrationScript).Path)
$source = $source.Replace('[Microsoft.Win32.RegistryKey]::OpenBaseKey', '[TestNativeRegistry]::OpenBaseKey')
$source = $source.Replace('[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)', '$PSScriptRoot')
Assert-Test ($source -match 'TestNativeRegistry' -and $source -notmatch 'Win32.Registry|HKCU:|HKLM:|GetFolderPath|LOCALAPPDATA') 'Isolation failed'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('nrr-test-' + [guid]::NewGuid().ToString('N'))
$scripts = Join-Path $tempRoot 'scripts'
$entry = Join-Path $scripts 'register-browser-native-host.ps1'
$manifest = Join-Path $scripts 'NetRuleRouter\NativeMessagingHosts\netrulerouter.chromium.v1.json'
$id = 'pijehckagpjeemkbbmkcejkbkadecoid'
$name = 'netrulerouter.chromium.v1'
$chrome = "Software\Google\Chrome\NativeMessagingHosts\$name"
$edge = "Software\Microsoft\Edge\NativeMessagingHosts\$name"
$yandex = "Software\Yandex\YandexBrowser\NativeMessagingHosts\$name"
$view = if ([Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Registry32' }
$user = [TestNativeRegistry]::OpenBaseKey('CurrentUser', $view)
$keys = [TestNativeRegistry]::Keys
$legacy = $user.CreateSubKey('Software\Google\Chrome\NativeMessagingHosts\netrulerouter')
$legacy.SetValue('', 'older.json', 'String')
$null = New-Item -ItemType Directory -Path $tempRoot
try {
    $null = New-Item -ItemType Directory -Path $scripts
    [IO.File]::WriteAllText($entry, $source, [Text.Encoding]::UTF8)
    [IO.File]::WriteAllText((Join-Path $scripts 'chromium-id.txt'), $id)
    [IO.File]::WriteAllText((Join-Path $tempRoot 'nrr-browser-native-host.exe'), '')

    & $entry -Action Check -Browser All
    & $entry -Action Install -Browser All -WhatIf
    Assert-Test ($keys.Count -eq 1 -and !(Test-Path -LiteralPath $manifest)) 'Check or WhatIf changed state'
    foreach ($hive in 'LocalMachine', 'CurrentUser') {
        foreach ($candidate in 'Registry32', 'Registry64') {
            if ($candidate -eq 'Registry64' -and ![Environment]::Is64BitOperatingSystem) { continue }
            $foreign = "$hive/$candidate/$chrome"
            $keys[$foreign] = [TestNativeKey]::new()
            Assert-Refused { & $entry -Action Check -Browser Yandex }
            Assert-Refused { & $entry -Action Install -Browser Yandex }
            Assert-Test ($keys.Count -eq 2 -and !(Test-Path -LiteralPath $manifest)) 'Chrome collision was ignored'
            $keys.Remove($foreign)
        }
    }
    $fallback = "CurrentUser/$view/Software\Chromium\NativeMessagingHosts\$name"
    $keys[$fallback] = [TestNativeKey]::new()
    Assert-Refused { & $entry -Action Install -Browser Edge }
    $keys.Remove($fallback)
    [TestNativeRegistry]::Fail = "create/$edge"
    Assert-Refused { & $entry -Action Install -Browser All }
    Assert-Test ($keys.Count -eq 1 -and !(Test-Path -LiteralPath $manifest)) 'Partial installation survived'

    Assert-Refused { & $entry -Action Install -Browser Yandex }
    Assert-Test ($keys.Count -eq 1 -and !(Test-Path -LiteralPath $manifest)) 'Yandex-only must not silently enable Chrome or create an unusable registration'
    & $entry -Action Install -Browser ChromeAndYandex
    Assert-Test ($user.OpenSubKey($chrome) -and $user.OpenSubKey($yandex) -and !$user.OpenSubKey($edge)) 'Missing shared registration or unexpected Edge key'
    Assert-Refused { & $entry -Action Remove -Browser Chrome }
    Assert-Test ($keys.Count -eq 3) 'Removing Chrome broke Yandex'
    & $entry -Action Remove -Browser ChromeAndYandex
    Assert-Test ($keys.Count -eq 1 -and !(Test-Path -LiteralPath $manifest)) 'Shared registration survived removal'
    & $entry -Action Install -Browser Chrome
    & $entry -Action Install -Browser Yandex
    $keys.Remove("CurrentUser/$view/$chrome")
    Assert-Refused { & $entry -Action Check -Browser Yandex }
    & $entry -Action Install -Browser Chrome
    & $entry -Action Install -Browser All
    & $entry -Action Install -Browser All
    & $entry -Action Check -Browser All
    $json = [IO.File]::ReadAllText($manifest)
    $descriptor = $json | ConvertFrom-Json
    Assert-Test ($descriptor.name -ceq $name -and $descriptor.path -eq (Join-Path $tempRoot 'nrr-browser-native-host.exe') -and
        $descriptor.allowed_origins.Count -eq 1 -and $descriptor.allowed_origins[0] -ceq "chrome-extension://$id/") 'Wrong host binding'
    foreach ($path in $chrome, $edge, $yandex) {
        Assert-Test ($user.OpenSubKey($path).GetValue('') -eq $manifest) 'Browser descriptor mismatch'
    }
    [IO.File]::Delete($manifest)
    Assert-Refused { & $entry -Action Check -Browser Yandex }
    [IO.File]::WriteAllText($manifest, $json + ' ')
    Assert-Refused { & $entry -Action Remove -Browser All }
    Assert-Refused { & $entry -Action Install -Browser Chrome }
    Assert-Test ($keys.Count -eq 4 -and [IO.File]::ReadAllText($manifest) -ceq ($json + ' ')) 'Modified manifest was overwritten'
    [IO.File]::WriteAllText($manifest, $json)
    $user.OpenSubKey($edge).SetValue('NetRuleRouterInstallPath', 'another-install', 'String')
    Assert-Refused { & $entry -Action Remove -Browser All }
    Assert-Test ($keys.Count -eq 4) 'Removed a foreign key'
    $user.OpenSubKey($edge).SetValue('NetRuleRouterInstallPath', $tempRoot, 'String')
    [TestNativeRegistry]::Fail = "delete/$edge"
    Assert-Refused { & $entry -Action Remove -Browser All }
    Assert-Test ($keys.Count -eq 4 -and [IO.File]::ReadAllText($manifest) -ceq $json) 'Partial removal survived'
    & $entry -Action Remove -Browser Yandex
    Assert-Test ($keys.Count -eq 3 -and (Test-Path -LiteralPath $manifest)) 'Removed another browser manifest'
    & $entry -Action Remove -Browser All
    & $entry -Action Remove -Browser All
    Assert-Test ($keys.Count -eq 1 -and !(Test-Path -LiteralPath $manifest) -and
        $user.OpenSubKey('Software\Google\Chrome\NativeMessagingHosts\netrulerouter').GetValue('') -ceq 'older.json') 'Legacy registration changed'
    'PASS native host registration'
} finally {
    if ((Get-Item -LiteralPath $tempRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
    foreach ($path in @($scripts, (Join-Path $scripts 'NetRuleRouter'), (Split-Path -Parent $manifest))) {
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected link in test directory'
        }
    }
    foreach ($path in @($entry, $manifest, (Join-Path $scripts 'chromium-id.txt'), (Join-Path $tempRoot 'nrr-browser-native-host.exe'))) {
        if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
    foreach ($path in @((Split-Path -Parent $manifest), (Join-Path $scripts 'NetRuleRouter'), $scripts, $tempRoot)) {
        if (Test-Path -LiteralPath $path) { [IO.Directory]::Delete($path) }
    }
}
