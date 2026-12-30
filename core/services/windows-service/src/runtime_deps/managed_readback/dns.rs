//! Inspect the machine's effective NRPT and ownership of the Mode-B sockets.
//! The result describes current configuration and local endpoints. It cannot
//! establish how any user's query or packet was processed.

use nrr_platform_windows::dns_redirect::{CommandRunner, PowerShellRunner};

// NRPT and endpoint data stay inside the read-only subprocess. Only one fixed
// verdict is returned. Row limits include a sentinel so a truncated selection
// can never be taken as complete. MSFT_NetTCPConnection State 2 is Listen.
const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$WarningPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3.0

function Test-NrrListener($rows) {
    if ($rows.Count -ge 65) { throw 'DNS endpoint inventory exceeded its bound' }
    $covering = 0
    $owned = $true
    foreach ($row in $rows) {
        [System.Net.IPAddress]$address = $null
        if ($row.LocalPort -ne 53 -or $null -eq $row.OwningProcess -or
            -not [System.Net.IPAddress]::TryParse($row.LocalAddress, [ref]$address)) {
            throw 'DNS endpoint inventory contains an unreadable row'
        }
        $v4 = $address
        if ($address.IsIPv4MappedToIPv6) { $v4 = $address.MapToIPv4() }
        if ($v4.Equals([System.Net.IPAddress]::Loopback) -or
            $v4.Equals([System.Net.IPAddress]::Any) -or
            $address.Equals([System.Net.IPAddress]::IPv6Any)) {
            $covering += 1
            $owned = $owned -and $address.Equals([System.Net.IPAddress]::Loopback) -and
                ($row.OwningProcess -eq $nrrServicePid)
        }
    }
    return ($covering -eq 1 -and $owned)
}

function Test-NrrPolicy($rules) {
    if ($rules.Count -ne 1) { return $false }
    $rule = $rules[0]
    $namespaces = @($rule.Namespace)
    $servers = @($rule.NameServers)
    $alternateDns = @($rule.DirectAccessDnsServers | Where-Object { $_ } | Select-Object -First 1)
    return ($namespaces.Count -eq 1 -and $namespaces[0] -ceq '.' -and
        $servers.Count -eq 1 -and $servers[0] -ceq '127.0.0.1' -and
        $rule.DirectAccessEnabled -ne $true -and $alternateDns.Count -eq 0)
}

$endpointQuery = @{ Namespace = 'root/StandardCimv2' }
for ($nrrRead = 0; $nrrRead -lt 2; $nrrRead++) {
    $rules = @(Get-DnsClientNrptPolicy -Effective | Select-Object -First 2)
    $udp = @(Get-CimInstance @endpointQuery -ClassName MSFT_NetUDPEndpoint -Filter 'LocalPort = 53' |
        Select-Object -First 65)
    $tcp = @(Get-CimInstance @endpointQuery -ClassName MSFT_NetTCPConnection -Filter 'LocalPort = 53 AND State = 2' |
        Select-Object -First 65)
    if (@($tcp | Where-Object { $_.State -ne 2 } | Select-Object -First 1).Count -ne 0) {
        throw 'DNS TCP inventory contains a non-listener'
    }
    $policy = Test-NrrPolicy $rules
    $udpOwned = Test-NrrListener $udp
    $tcpOwned = Test-NrrListener $tcp
    if (-not ($udpOwned -and $tcpOwned)) { 'listener-mismatch'; exit 0 }
    if (-not $policy) { 'policy-mismatch'; exit 0 }
}
'confirmed'
"#;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Confirmed,
    ListenerMismatch,
    PolicyMismatch,
}

fn read(runner: &impl CommandRunner, service_pid: u32) -> Result<Verdict, String> {
    let output = runner
        .run_powershell(&format!("$nrrServicePid = [uint32]{service_pid}\n{SCRIPT}"))
        .map_err(|_| "Windows effective DNS read failed")?;
    if !output.success || !output.stderr.is_empty() {
        return Err("Windows effective DNS read failed".into());
    }
    let verdict = output
        .stdout
        .strip_suffix("\r\n")
        .or_else(|| output.stdout.strip_suffix('\n'))
        .unwrap_or(&output.stdout);
    match verdict {
        "confirmed" => Ok(Verdict::Confirmed),
        "listener-mismatch" => Ok(Verdict::ListenerMismatch),
        "policy-mismatch" => Ok(Verdict::PolicyMismatch),
        _ => Err("Windows effective DNS verdict is unavailable".into()),
    }
}

pub(super) fn check() -> Result<(), String> {
    match read(&PowerShellRunner, std::process::id())? {
        Verdict::Confirmed => Ok(()),
        Verdict::ListenerMismatch => {
            Err("Windows did not confirm exclusive service ownership of both DNS endpoints".into())
        }
        Verdict::PolicyMismatch => {
            Err("Windows effective NRPT does not select the loopback resolver exclusively".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_windows::{dns_redirect::CommandOutput, PlatformError};

    struct Output(CommandOutput);

    impl CommandRunner for Output {
        fn run_powershell(&self, _: &str) -> Result<CommandOutput, PlatformError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn managed_dns_verdict_refuses_failed_or_ambiguous_os_output() {
        let reported = |success: bool, stdout: &str, stderr: &str| {
            read(
                &Output(CommandOutput {
                    success,
                    stdout: stdout.into(),
                    stderr: stderr.into(),
                }),
                42,
            )
        };
        assert_eq!(reported(true, "confirmed\r\n", ""), Ok(Verdict::Confirmed));
        assert_eq!(
            reported(true, "listener-mismatch\r\n", ""),
            Ok(Verdict::ListenerMismatch)
        );
        assert_eq!(
            reported(true, "policy-mismatch\r\n", ""),
            Ok(Verdict::PolicyMismatch)
        );
        assert!(reported(false, "confirmed\r\n", "").is_err());
        assert!(reported(true, "confirmed\r\n", "incomplete").is_err());
        assert!(reported(true, "partial\r\nconfirmed\r\n", "").is_err());
        assert!(reported(true, "", "").is_err());
    }

    #[test]
    #[ignore = "read-only Windows NRPT and port ownership check for the test laptop"]
    fn managed_native_dns_readback_refuses_test_process() {
        let observed = read(&PowerShellRunner, std::process::id())
            .expect("Windows effective NRPT and both port tables must be read successfully");
        assert_eq!(observed, Verdict::ListenerMismatch);
    }
}
