param(
    [string]$DatasetRoot = 'E:\Work\datacon\APT_AGENT\synthetic_train_v2',
    [string]$TrainRoot = 'E:\Work\datacon\APT_AGENT\train',
    [string]$BackupRoot = 'E:\Work\datacon\APT_AGENT\synthetic_train_v1_replaced_20261205'
)
$ErrorActionPreference = 'Stop'
$datasetPath = (Resolve-Path -LiteralPath $DatasetRoot).ProviderPath.TrimEnd('\')
$trainPath = (Resolve-Path -LiteralPath $TrainRoot).ProviderPath.TrimEnd('\')
$backupPath = [IO.Path]::GetFullPath($BackupRoot).TrimEnd('\')
if ($backupPath.Equals($trainPath, [StringComparison]::OrdinalIgnoreCase) -or $backupPath.StartsWith($trainPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Backup must be outside the training directory.'
}
if (Test-Path -LiteralPath $backupPath) { throw 'Backup path already exists; no replacement performed.' }
foreach ($reportName in @('validation.json', 'quality_audit.json', 'logkit_compatibility.json')) {
    $report = Get-Content -LiteralPath (Join-Path $datasetPath $reportName) -Raw | ConvertFrom-Json
    if ($report.ok -ne $true) { throw "Dataset report not passed: $reportName" }
}
$manifest = Get-Content -LiteralPath (Join-Path $datasetPath 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.schema_version -ne 2 -or $manifest.reused_a_records -ne 0 -or $manifest.scenes.Count -ne 12) {
    throw 'Expected a complete independent v2 dataset.'
}
$protected = @{}
foreach ($original in @('A1', 'A2', 'A3')) {
    foreach ($path in Get-ChildItem -LiteralPath (Join-Path $trainPath $original) -File -Recurse) {
        $protected[$path.FullName] = (Get-FileHash -LiteralPath $path.FullName -Algorithm SHA256).Hash
    }
}
$stagingPath = Join-Path $trainPath '.synthetic-v2-staging'
if (Test-Path -LiteralPath $stagingPath) { throw 'Staging path exists; inspect it before retrying.' }
New-Item -ItemType Directory -Path $stagingPath | Out-Null
$copiedFiles = 0
foreach ($scene in $manifest.scenes) {
    $targetName = $scene.train_scene
    if ($targetName -notmatch '^A([4-9]|1[0-5])$') { throw "Unexpected train target: $targetName" }
    $sourcePath = Join-Path $datasetPath ('scenes\' + $scene.scene)
    $stagedScene = Join-Path $stagingPath $targetName
    Copy-Item -LiteralPath $sourcePath -Destination $stagedScene -Recurse
    foreach ($sourceFile in Get-ChildItem -LiteralPath $sourcePath -File -Recurse) {
        $relative = $sourceFile.FullName.Substring($sourcePath.Length).TrimStart('\')
        $copyFile = Join-Path $stagedScene $relative
        if ((Get-FileHash -LiteralPath $sourceFile.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $copyFile -Algorithm SHA256).Hash) {
            throw "Staged copy hash differs: $targetName\$relative"
        }
        $copiedFiles++
    }
}
New-Item -ItemType Directory -Path $backupPath | Out-Null
foreach ($scene in $manifest.scenes) {
    $targetPath = [IO.Path]::GetFullPath((Join-Path $trainPath $scene.train_scene))
    if ([IO.Path]::GetDirectoryName($targetPath) -ne $trainPath) { throw 'Resolved target escaped train.' }
    if (Test-Path -LiteralPath $targetPath) {
        Move-Item -LiteralPath $targetPath -Destination (Join-Path $backupPath $scene.train_scene)
    }
    Move-Item -LiteralPath (Join-Path $stagingPath $scene.train_scene) -Destination $targetPath
}
Remove-Item -LiteralPath $stagingPath
foreach ($originalFile in $protected.Keys) {
    if ((Get-FileHash -LiteralPath $originalFile -Algorithm SHA256).Hash -ne $protected[$originalFile]) {
        throw "Original A file changed: $originalFile"
    }
}
$installReport = @{
    ok = $true
    dataset_root = $datasetPath
    train_root = $trainPath
    replaced = @($manifest.scenes.train_scene)
    previous_scenes_backup = $backupPath
    independent_copy_files_sha256_verified = $copiedFiles
    original_files_sha256_unchanged = $protected.Count
}
$installReport | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $datasetPath 'installation.json') -Encoding utf8
Write-Output "Installed A4-A15: $copiedFiles copied files verified; $($protected.Count) original files unchanged; old scenes backed up to $backupPath"
