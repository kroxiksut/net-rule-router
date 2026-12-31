# Embedded by the W11-VB-only feature. The caller supplies an operation, a lease id and the first lifetime.
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'W11-VB' -or ![Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
    throw 'Wrong scope'
}
$addr = '127.0.0.1'
$endpoint = 'ipport=127.0.0.1:443'
$template = 'https://127.0.0.1/dns-query'
$netsh = "$env:SystemRoot\System32\netsh.exe"
$journal = 'HKLM:\SOFTWARE\NetRuleRouterLabLocalDohV1'
$my = 'Cert:\LocalMachine\My'
$roots = 'Cert:\LocalMachine\Root'
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$machine = [Security.Cryptography.CngKeyOpenOptions]::MachineKey

function Read-Template {
    @(Get-DnsClientDohServerAddress | Where-Object ServerAddress -eq $addr)
}
function Read-Binding {
    $text = (& $netsh http show sslcert $endpoint | Out-String)
    if ($LASTEXITCODE -ne 0) {
        # An empty slot and a failed enumeration must not be confused.
        $all = (& $netsh http show sslcert | Out-String)
        if ($LASTEXITCODE -ne 0 -or $all -match '(?m)(127\.0\.0\.1|0\.0\.0\.0|\[::\]):443\s*$') { throw 'TLS inventory unavailable' }
        return
    }
    if ($text -notmatch '(?m)127\.0\.0\.1:443\s*$') { throw 'Unexpected TLS inventory' }
    $text
}
function Assert-Binding($text, $hash, $id) {
    foreach ($value in @('127.0.0.1:443', $hash, "{$id}", 'MY')) {
        if ($text -notmatch ('(?im):\s*' + [regex]::Escape($value) + '\s*$')) { throw 'Binding changed' }
    }
}
function Read-Digest($cert) {
    [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData))
}
function Assert-Leaf($cert) {
    $bc = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
    $san = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
    $eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($bc.Count -ne 1 -or !$bc[0].Critical -or $bc[0].CertificateAuthority -or
        $san.Count -ne 1 -or [BitConverter]::ToString($san[0].RawData) -ne '30-06-87-04-7F-00-00-01' -or
        $eku.Count -ne 1 -or $eku[0].EnhancedKeyUsages.Count -ne 1 -or
        $eku[0].EnhancedKeyUsages[0].Value -ne '1.3.6.1.5.5.7.3.1') { throw 'Invalid server certificate' }
}
function Get-KeyName($cert) {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try {
        if (!$rsa.Key.IsMachineKey -or $rsa.Key.Provider.Provider -ne $provider.Provider -or
            $rsa.Key.ExportPolicy -ne 0 -or !$rsa.Key.KeyName) { throw 'Unexpected key' }
        $rsa.Key.KeyName
    } finally { if ($rsa) { $rsa.Dispose() } }
}
function Undo-LegacyLease {
    if (!(Test-Path -LiteralPath $journal)) { return }
    $j = Get-ItemProperty -LiteralPath $journal
    $binding = $null
    $id = $j.Lease
    if ($id -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or $j.Stage -notin 0,1,2,3) {
        throw 'Unknown recovery record'
    }
    $certs = @(Get-ChildItem -LiteralPath $my | Where-Object FriendlyName -eq "NRR-Lab-$id")
    if ($certs.Count -gt 1) { throw 'Ambiguous certificate' }
    $cert = $certs[0]
    if ($cert) {
        if (!$j.Hash -or !$j.Digest -or !$j.KeyName) { throw 'Unconfirmed key ownership' }
        $keyName = Get-KeyName $cert
        if (($j.Hash -and $j.Hash -ne $cert.Thumbprint) -or
            ($j.Digest -and $j.Digest -ne (Read-Digest $cert)) -or
            ($j.KeyName -and $j.KeyName -ne $keyName)) { throw 'Certificate changed' }
    } else {
        if ($j.Hash -and (Test-Path -LiteralPath (Join-Path $my $j.Hash))) { throw 'Certificate renamed' }
        $keyName = $j.KeyName
    }
    if ($j.Stage -ge 1) {
        if ($j.Hash -notmatch '^[A-F0-9]{40}$' -or !$j.Digest -or !$keyName) { throw 'Incomplete journal' }
        $rootPath = Join-Path $roots $j.Hash
        if ((Test-Path -LiteralPath $rootPath) -and
            (Read-Digest (Get-Item -LiteralPath $rootPath)) -ne $j.Digest) { throw 'Trust changed' }
        if ($j.Stage -ge 2) {
            $binding = Read-Binding
            if ($binding) { Assert-Binding $binding $j.Hash $id }
        }
        if ($j.Stage -eq 2 -and @(Read-Template).Count) { throw 'Unconfirmed DNS ownership' }
        if ($j.Stage -eq 3) {
            $current = @(Read-Template)
            if ($current.Count) {
                if ($current.Count -ne 1 -or $current[0].DohTemplate -cne $template -or
                    !$current[0].AutoUpgrade -or $current[0].AllowFallbackToUdp) { throw 'DNS changed' }
                Remove-DnsClientDohServerAddress -ServerAddress $addr -Confirm:$false
                if (@(Read-Template).Count) { throw 'DNS removal failed' }
            }
        }
        if ($binding) {
            Assert-Binding (Read-Binding) $j.Hash $id
            & $netsh http delete sslcert $endpoint | Out-Null
            if ($LASTEXITCODE -ne 0 -or (Read-Binding)) { throw 'TLS removal failed' }
        }
        if (Test-Path -LiteralPath $rootPath) {
            if ((Read-Digest (Get-Item -LiteralPath $rootPath)) -ne $j.Digest) { throw 'Trust changed' }
            Remove-Item -LiteralPath $rootPath -Force
            if (Test-Path -LiteralPath $rootPath) { throw 'Trust removal failed' }
        }
    }
    if ($cert) {
        $path = Join-Path $my $cert.Thumbprint
        $cert.Dispose()
        Remove-Item -LiteralPath $path -DeleteKey -Force
        if (Test-Path -LiteralPath $path) { throw 'Certificate removal failed' }
    }
    if ($keyName -and [Security.Cryptography.CngKey]::Exists($keyName,$provider,$machine)) {
        throw 'Key still present'
    }
    if (@(Get-ChildItem -LiteralPath $journal).Count) { throw 'Unknown journal children' }
    Remove-Item -LiteralPath $journal
}

# One flushed registry value is the commit boundary. Keep both identities
# while HTTP.sys may be serving either certificate, including after a timeout.
$location = 'SOFTWARE\NetRuleRouterLabLocalDohV2'
function Save-State {
    $record = ConvertTo-Json -InputObject $state -Depth 4 -Compress
    $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($location)
    try {
        $key.SetValue('State', $record)
        $key.Flush()
    } finally { $key.Dispose() }
}
function Read-State {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($location)
    if (!$key) { return }
    try {
        if ($key.SubKeyCount -or $key.ValueCount -gt 1) { throw 'Foreign journal data' }
        if (!$key.ValueCount) { return }
        $record = $key.GetValue('State')
        if (!$record -or $record.Length -gt 8192) { throw 'Invalid record' }
        $value = ConvertFrom-Json -InputObject $record
        if ($value.Owner -cnotmatch '^[0-9a-f]{32}$' -or
            ($owner -and $value.Owner -cne $owner)) { throw 'Owner mismatch' }
        $value
    } finally { $key.Dispose() }
}
function Check-Template {
    $current = @(Read-Template)
    if (!$current.Count) { return $false }
    if ($current.Count -ne 1 -or $current[0].DohTemplate -cne $uri -or
        !$current[0].AutoUpgrade -or $current[0].AllowFallbackToUdp) { throw 'DNS changed' }
    return $true
}
function Read-Leaf($part) {
    if ($part.Id -cnotmatch '^[0-9a-f]{32}$' -or
        ($part.Hash -and $part.Hash -notmatch '^[0-9A-F]{40}$')) { throw 'Invalid leaf record' }
    $label = "NRR-Lab-$($part.Id)"
    $items = @(Get-ChildItem -LiteralPath $my | Where-Object FriendlyName -eq $label)
    if ($items.Count -gt 1) { throw 'Ambiguous certificate' }
    if (!$items.Count) {
        if ($part.Hash -and (Test-Path -LiteralPath (Join-Path $my $part.Hash))) { throw 'Renamed leaf' }
        return
    }
    $cert = $items[0]
    Assert-Leaf $cert
    if ((Get-KeyName $cert) -cne $label -or
        ($part.Hash -and ($part.Hash -ne $cert.Thumbprint -or $part.Digest -ne (Read-Digest $cert)))) {
        throw 'Leaf identity changed'
    }
    $cert
}
function Remove-Leaf($part) {
    if (!$part) { return }
    $cert = Read-Leaf $part
    if ($part.Hash) {
        $all = (& $netsh http show sslcert | Out-String)
        if ($LASTEXITCODE -ne 0 -or $all -match [regex]::Escape($part.Hash)) { throw 'TLS reference remains' }
        $path = Join-Path $roots $part.Hash
        if (Test-Path -LiteralPath $path) {
            if ((Read-Digest (Get-Item -LiteralPath $path)) -ne $part.Digest) { throw 'Trust changed' }
            Remove-Item -LiteralPath $path -Force
            if (Test-Path -LiteralPath $path) { throw 'Trust removal failed' }
        }
    }
    if ($cert) {
        $path = Join-Path $my $cert.Thumbprint
        $cert.Dispose()
        Remove-Item -LiteralPath $path -DeleteKey -Force
        if (Test-Path -LiteralPath $path) { throw 'Certificate removal failed' }
    }
    $name = "NRR-Lab-$($part.Id)"
    if ([Security.Cryptography.CngKey]::Exists($name,$provider,$machine)) {
        # Only the pre-reserved random container with our second marker.
        $key = [Security.Cryptography.CngKey]::Open($name,$provider,$machine)
        try {
            $marker = $key.GetProperty('Friendly Name',0).GetValue()
            if ([Text.Encoding]::Unicode.GetString($marker).TrimEnd([char]0) -cne $name) {
                throw 'Unconfirmed key'
            }
            $key.Delete()
        } finally { $key.Dispose() }
        if ([Security.Cryptography.CngKey]::Exists($name,$provider,$machine)) { throw 'Key still present' }
    }
}
function Issue-Leaf($lifetime) {
    $id = [guid]::NewGuid().ToString('N')
    $label = "NRR-Lab-$id"
    if ([Security.Cryptography.CngKey]::Exists($label,$provider,$machine)) { throw 'Key collision' }
    $state.Next = [pscustomobject]@{ Id=$id; Hash=''; Digest='' }
    Save-State
    $argsCert = @{
        Container = $label
        KeyFriendlyName = $label
        Type = 'Custom'
        Subject = 'CN=127.0.0.1'
        FriendlyName = "NRR-Lab-$id"
        CertStoreLocation = $my
        Provider = $provider.Provider
        KeyAlgorithm = 'RSA'
        KeyLength = 2048
        HashAlgorithm = 'SHA256'
        KeyExportPolicy = 'NonExportable'
        KeyUsage = @('DigitalSignature','KeyEncipherment')
        TextExtension = @('2.5.29.17={text}IPAddress=127.0.0.1','2.5.29.37={text}1.3.6.1.5.5.7.3.1')
        Extension = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true)
        NotAfter = [datetime]::Now.AddMinutes($lifetime)
    }
    $cert = New-SelfSignedCertificate @argsCert
    $hash = $cert.Thumbprint
    Assert-Leaf $cert
    if ((Get-KeyName $cert) -cne $label -or (Test-Path -LiteralPath (Join-Path $roots $hash))) {
        throw 'Unexpected leaf identity'
    }
    $state.Next.Hash = $hash
    $state.Next.Digest = Read-Digest $cert
    Save-State
    $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    try {
        $store.Open('ReadWrite')
        $store.Add($public)
    } finally { $store.Close(); $public.Dispose() }
}
function Set-Binding($verb, $part) {
    & $netsh http $verb sslcert $endpoint "certhash=$($part.Hash)" "appid={$app}" certstorename=MY disablelegacytls=enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'TLS registration failed' }
    Assert-Binding (Read-Binding) $part.Hash $app
}
function Verify-Tls($part) {
    $hash = $part.Hash
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect($addr,443)
        $tls = [Net.Security.SslStream]::new($client.GetStream())
        $tls.ReadTimeout = 3000
        $tls.WriteTimeout = 3000
        $tls.AuthenticateAsClient($addr)
        if ($tls.RemoteCertificate.GetCertHashString() -ne $hash -or
            [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($tls.RemoteCertificate.GetRawCertData())) -ne $part.Digest) { throw 'Different TLS endpoint' }
    } finally { if ($tls) { $tls.Dispose() }; $client.Dispose() }
}
function Commit-Next {
    $state.Retired = $state.Active
    $state.Active = $state.Next
    $state.Next = $null
    Save-State
    if ($state.Retired) {
        Remove-Leaf $state.Retired
        $state.Retired = $null
        Save-State
    }
}
function Start-Lease {
    if (@(Read-Template).Count -or (Read-Binding)) { throw 'Occupied endpoint' }
    Issue-Leaf $minutes
    if (Read-Binding) { throw 'TLS occupied' }
    Set-Binding 'add' $state.Next
    Verify-Tls $state.Next
    if (@(Read-Template).Count) { throw 'DNS occupied' }
    # The random, per-lease path identifies our exact template even if the
    # service dies inside Add-DnsClientDohServerAddress.
    Add-DnsClientDohServerAddress -ServerAddress $addr -DohTemplate $uri -AutoUpgrade $true -AllowFallbackToUdp $false | Out-Null
    if (!(Check-Template)) { throw 'No template' }
    Commit-Next
}
function Undo-State {
    $binding = Read-Binding
    if ($binding) {
        $matchesLease = $false
        foreach ($part in @($state.Active, $state.Next)) {
            if (!$part.Hash) { continue }
            if ($binding -match [regex]::Escape($part.Hash)) {
                Assert-Binding $binding $part.Hash $app
                $bound = $part
                $matchesLease = $true
            }
        }
        if (!$matchesLease) { throw 'Foreign TLS binding' }
    }
    if (Check-Template) {
        Remove-DnsClientDohServerAddress -ServerAddress $addr -Confirm:$false
        if (@(Read-Template).Count) { throw 'DNS removal failed' }
    }
    if ($binding) {
        Assert-Binding (Read-Binding) $bound.Hash $app
        & $netsh http delete sslcert $endpoint | Out-Null
        if ($LASTEXITCODE -ne 0 -or (Read-Binding)) { throw 'TLS removal failed' }
    }
    foreach ($part in @($state.Next, $state.Active, $state.Retired)) { Remove-Leaf $part }
    [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($location)
}
function Invoke-Lease {
    if (Test-Path -LiteralPath $journal) {
        if ($operation -ne 'recover' -or $owner) { throw 'Legacy lease present' }
        Undo-LegacyLease
    }
    $state = Read-State
    if ($operation -eq 'install') {
        if ($state) { throw 'Existing state' }
        $state = [pscustomobject]@{ Owner=$owner; Active=$null; Next=$null; Retired=$null }
    } elseif (!$state) {
        if ($operation -eq 'recover') { return }
        throw 'Missing lease'
    }
    $app = [guid]::ParseExact($state.Owner,'N').ToString()
    $uri = "$template/$($state.Owner)"
    switch ($operation) {
        'install' { Start-Lease }
        'renew' { Renew-Lease }
        'recover' { Undo-State }
        default { throw 'Unknown operation' }
    }
}

# Serialize even with a child of a crashed service that is still exiting.
$lock = [Threading.Mutex]::new($false,'Global\NRR-LabLocalDohV2')
$held = $false
try {
    try { $held = $lock.WaitOne(4000) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw 'Lease busy' }
    Invoke-Lease
    'lease-ok'
} finally {
    if ($held) { $lock.ReleaseMutex() }
    $lock.Dispose()
}
