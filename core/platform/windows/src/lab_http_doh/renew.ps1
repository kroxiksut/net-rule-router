function Renew-Lease {
    if (!(Check-Template) -or !$state.Active.Hash) { throw 'Missing active state' }
    $old = Read-Leaf $state.Active
    if (!$old) { throw 'Missing active certificate' }
    $binding = Read-Binding
    $resuming = $state.Next.Hash -and $binding -match [regex]::Escape($state.Next.Hash)
    if (!$resuming) {
        Assert-Binding $binding $state.Active.Hash $app
        if ($state.Retired -or $state.Next) {
            Remove-Leaf $state.Retired
            Remove-Leaf $state.Next
            $state.Next = $null
            $state.Retired = $null
            Save-State
        }
        if ($old.NotAfter.ToUniversalTime() -gt [datetime]::UtcNow.AddMinutes(15)) { return }
        Issue-Leaf 120
        if (!(Check-Template)) { throw 'Template disappeared' }
        Assert-Binding (Read-Binding) $state.Active.Hash $app
    }
    try {
        if ($resuming) {
            Assert-Binding $binding $state.Next.Hash $app
            if (!(Read-Leaf $state.Next)) { throw 'Missing pending leaf' }
        } else {
            Set-Binding 'update' $state.Next
        }
        Verify-Tls $state.Next
    } catch {
        $binding = Read-Binding
        if ($binding -match [regex]::Escape($state.Next.Hash) -and $old.NotAfter -gt [datetime]::Now) {
            Assert-Binding $binding $state.Next.Hash $app
            Set-Binding 'update' $state.Active
            Verify-Tls $state.Active
        }
        throw
    }
    Commit-Next
}
