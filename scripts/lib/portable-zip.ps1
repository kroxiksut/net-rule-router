# ZIP timestamps can only represent years 1980 through 2107. Exported source
# archives can legitimately contain older or newer file timestamps.
function Compress-NrrPortableArchive {
    param(
        [Parameter(Mandatory)] [string]$PackageRoot,
        [Parameter(Mandatory)] [string]$ArchivePath
    )

    # Work on the already staged package only. Leave one day at each end of
    # the ZIP range so converting local times to offsets cannot cross it.
    $minimum = [datetime]::new(1980, 1, 2, 0, 0, 0, [DateTimeKind]::Local)
    $maximum = [datetime]::new(2107, 12, 30, 0, 0, 0, [DateTimeKind]::Local)
    $items = @(Get-Item -LiteralPath $PackageRoot -Force) + @(Get-ChildItem -LiteralPath $PackageRoot -Recurse -Force)
    foreach ($item in $items) {
        if ($item.LastWriteTime.Year -lt 1980) {
            $item.LastWriteTime = $minimum
        } elseif ($item.LastWriteTime.Year -gt 2107) {
            $item.LastWriteTime = $maximum
        }
    }
    Compress-Archive -LiteralPath $PackageRoot -DestinationPath $ArchivePath -CompressionLevel Optimal
}
