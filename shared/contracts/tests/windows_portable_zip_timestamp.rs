#![cfg(windows)]
#![allow(clippy::expect_used)]

//! An exported source archive may give packaged files timestamps outside ZIP's range.

use std::path::Path;
use std::process::Command;

#[test]
fn portable_zip_accepts_old_and_future_export_timestamps() {
    let temp = tempfile::tempdir().expect("test directory");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = r#"
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:NRR_TEST_TEMP 'package'
$zip = Join-Path $env:NRR_TEST_TEMP 'package.zip'
New-Item -ItemType Directory -Path $folder | Out-Null
$old = Join-Path $folder 'old.txt'
$future = Join-Path $folder 'future.txt'
[IO.File]::WriteAllText($old, 'old content')
[IO.File]::WriteAllText($future, 'future content')
(Get-Item -LiteralPath $old).LastWriteTime = [datetime]::new(1970,1,1)
(Get-Item -LiteralPath $future).LastWriteTime = [datetime]::new(2108,1,1)
$helper = Join-Path $env:NRR_TEST_REPO 'scripts\lib\portable-zip.ps1'
if (Test-Path -LiteralPath $helper) {
    . $helper
    Compress-NrrPortableArchive -PackageRoot $folder -ArchivePath $zip
} else {
    Compress-Archive -Path $folder -DestinationPath $zip -CompressionLevel Optimal
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $files = @($archive.Entries | Where-Object { $_.Name -ne '' })
    if ($files.Count -ne 2) { throw 'Both files must be archived' }
    foreach ($entry in $files) {
        if ($entry.LastWriteTime.Year -lt 1980 -or $entry.LastWriteTime.Year -gt 2107) { throw 'Invalid ZIP timestamp' }
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $content = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($entry.Name -eq 'old.txt' -and $content -cne 'old content') { throw 'Old file content changed' }
        if ($entry.Name -eq 'future.txt' -and $content -cne 'future content') { throw 'Future file content changed' }
    }
} finally { $archive.Dispose() }
"#;
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .env("NRR_TEST_TEMP", temp.path())
        .env("NRR_TEST_REPO", root)
        .output()
        .expect("run Windows ZIP regression");
    assert!(
        output.status.success(),
        "ZIP packaging rejected exported timestamps:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
