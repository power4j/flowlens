# Run under both Windows PowerShell 5.1 and pwsh. No network or registry writes.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../install.ps1')
# Remove only the platform boundary functions so the installer inherits the
# doubles below. Fail before invoking anything if a boundary was renamed.
$ast = [scriptblock]::Create($source).Ast
foreach ($name in 'Get-UserPath','Set-UserPath','Get-NativeArchitecture','Test-Npcap') {
    $function = @($ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true))
    if ($function.Count -ne 1) { throw "Cannot isolate $name" }
    $source = $source.Replace($function[0].Extent.Text, '')
}
$installer = [scriptblock]::Create($source)
function Get-UserPath { $state.path }
function Set-UserPath([string]$Value) {
    if ($state.failPath) { throw 'Simulated PATH write failure' }
    $state.path = $Value
}
function Get-NativeArchitecture { $state.cpu }
function Test-Npcap { $state.npcap }
function Invoke-RestMethod {
    param($Uri)
    if ($Uri -ne 'https://api.github.com/repos/power4j/flowlens/releases/latest') { throw "Unexpected API $Uri" }
    if ($state.fault -eq 'api') { throw 'API unavailable' }
    @{ tag_name = $state.latest; draft = $false; prerelease = $false }
}
function Invoke-WebRequest {
    param($Uri, $OutFile)
    $state.requests++
    $base = "https://github.com/power4j/flowlens/releases/download/$($state.target)"
    $archive = "flowlens-$($state.target)-windows-$($state.arch).zip"
    if ($Uri -eq "$base/SHA256SUMS") {
        if ($state.fault -eq 'no sums') { throw 'No checksums' }
        $hash = (Get-FileHash -LiteralPath $fixture).Hash.ToLowerInvariant()
        if ($state.fault -eq 'bad hash') { $hash = '0' * 64 }
        $lines = @("$hash  $archive.old")
        if ($state.fault -ne 'missing entry') { $lines += "$hash  $archive" }
        if ($state.fault -eq 'duplicate') { $lines += "$hash  $archive" }
        Set-Content -LiteralPath $OutFile -Value $lines -Encoding Ascii
    } elseif ($Uri -eq "$base/$archive") {
        if ($state.fault -eq '404') { throw 'Package not found' }
        Copy-Item -LiteralPath $fixture -Destination $OutFile
        if ($state.fault -eq 'concurrent edit') { Set-Content -LiteralPath $exe -Value 'user' }
        if ($state.fault -eq 'interrupted') { throw 'Download interrupted' }
    } else { throw "Unexpected download $Uri" }
}

function Assert-True($Condition, $Message) {
    if (!$Condition) { throw $Message }
}
function Expect-Failure([scriptblock]$Action) {
    try { & $Action *> $null } catch { return }
    throw 'Expected installer failure'
}
function Read-Manifest { Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json }
function Assert-Installed($Tag) {
    $record = Read-Manifest
    Assert-True ($record.version -eq $Tag -and $record.architecture -eq $state.arch) 'Wrong version or CPU'
    Assert-True ((Get-Content -LiteralPath $exe) -eq $Tag) 'Wrong executable'
    Assert-True ($record.sha256 -eq (Get-FileHash -LiteralPath $exe).Hash) 'Wrong executable hash'
    Assert-True ((Get-Content -LiteralPath $license) -eq "License $Tag") 'Wrong license'
}
function Select-Package($Tag) {
    $state.target = $Tag
    $state.latest = $Tag
    $script:fixture = Join-Path $work "$Tag.zip"
}
function Install-Old {
    Select-Package v1.0.0
    & $installer *> $null
    Select-Package v1.1.0
}
function Test-Case($Name, [scriptblock]$Action) {
    $script:count++
    $env:LOCALAPPDATA = Join-Path $work "case $count"
    $env:Path = $originalPath
    $root = Join-Path $env:LOCALAPPDATA 'FlowLens'
    $bin = Join-Path $root 'bin'
    $exe = Join-Path $bin 'flowlens.exe'
    $license = Join-Path $root 'LICENSE'
    $manifest = Join-Path $root 'install.json'
    $state = @{ path = '%USERPROFILE%\Tools;C:\Other Tools'; cpu = 'AMD64'; arch = 'x86_64'
        npcap = $true; requests = 0 }
    Select-Package v1.1.0
    try {
        & $Action
        Write-Host "PASS $Name"
    } catch {
        $script:failed++
        Write-Host "FAIL $Name - $_ $($_.ScriptStackTrace)"
    }
}

$originalPath = $env:Path
$originalLocal = $env:LOCALAPPDATA
$work = Join-Path ([IO.Path]::GetTempPath()) "flowlens $([char]0x6d4b)$([char]0x8bd5) $([guid]::NewGuid())"
$count = $failed = 0
try {
    [void][IO.Directory]::CreateDirectory($work)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($tag in 'v1.0.0','v1.1.0','v2.0.0','missing') {
        $dir = Join-Path $work $tag
        [void][IO.Directory]::CreateDirectory($dir)
        Set-Content (Join-Path $dir LICENSE) "License $tag"
        if ($tag -ne 'missing') { Set-Content (Join-Path $dir flowlens.exe) $tag }
        [IO.Compression.ZipFile]::CreateFromDirectory($dir, "$dir.zip")
    }
    Test-Case 'A01 fresh install via iex' {
        $source | Invoke-Expression *> $null
        Assert-Installed v1.1.0
        Assert-True ((Read-Manifest).pathAdded -and ($env:Path -split ';') -contains $bin) 'Missing PATH'
    }
    Test-Case 'A02 same version skips download' {
        & $installer *> $null
        $state.requests = 0
        $before = $state.path
        & $installer *> $null
        Assert-True (!$state.requests -and $state.path -ceq $before) 'Repeated work'
    }
    Test-Case 'A03 upgrade' { Install-Old; & $installer *> $null; Assert-Installed v1.1.0 }
    Test-Case 'A04 no implicit downgrade' {
        Select-Package v2.0.0
        & $installer *> $null
        Select-Package v1.1.0
        & $installer *> $null
        Assert-Installed v2.0.0
    }
    Test-Case 'A05 pin without latest API' {
        Select-Package v1.0.0
        $state.fault = 'api'
        & $installer -Version v1.0.0 *> $null
        Assert-Installed v1.0.0
    }
    Test-Case 'A06 explicit downgrade' {
        & $installer *> $null
        Select-Package v1.0.0
        & $installer -Version v1.0.0 *> $null
        Assert-Installed v1.0.0
    }
    Test-Case 'A07 force downloads again' {
        & $installer *> $null
        $state.requests = 0
        & $installer -Force *> $null
        Assert-True ($state.requests -ge 2) 'Force ignored'
        Assert-Installed v1.1.0
    }
    Test-Case 'A08 repair missing binary' {
        & $installer *> $null
        Remove-Item -LiteralPath $exe
        & $installer *> $null
        Assert-Installed v1.1.0
    }
    Test-Case 'A09 Unicode and spaces in local path' {
        & $installer *> $null
        Assert-True ($exe.Contains([char]0x6d4b) -and (Test-Path -LiteralPath $exe)) 'Unicode path failed'
    }
    Test-Case 'B01 AMD64' {
        & $installer *> $null
        Assert-True ((Read-Manifest).architecture -eq 'x86_64') 'Wrong x64 package'
    }
    Test-Case 'B02 ARM64' {
        $state.cpu = 'ARM64'
        $state.arch = 'aarch64'
        & $installer *> $null
        Assert-Installed v1.1.0
    }
    Test-Case 'B03 native ARM64 takes precedence over emulated x64 shell' {
        $cpu = $env:PROCESSOR_ARCHITECTURE
        try {
            $env:PROCESSOR_ARCHITECTURE = 'AMD64'
            $state.cpu = 'ARM64'
            $state.arch = 'aarch64'
            & $installer *> $null
            Assert-Installed v1.1.0
        } finally { $env:PROCESSOR_ARCHITECTURE = $cpu }
    }
    Test-Case 'B04 unsupported CPU' {
        $state.cpu = 'x86'
        Expect-Failure { & $installer }
        Assert-True (!$state.requests) 'Downloaded on unsupported CPU'
    }
    foreach ($present in $false,$true) {
        Test-Case "Npcap present=$present" {
            $state.npcap = $present
            $log = (& $installer *>&1 | Out-String)
            Assert-Installed v1.1.0
            Assert-True (($log -match 'npcap\.com') -ne $present) 'Incorrect Npcap guidance'
        }
    }
    foreach ($fault in 'api','404','no sums','bad hash','missing entry','duplicate','broken zip','missing exe','interrupted') {
        Test-Case "Failed upgrade - $fault" {
            Install-Old
            $state.fault = $fault
            if ($fault -eq 'broken zip') { $fixture = Join-Path $work 'broken.zip'; Set-Content $fixture 'broken' }
            if ($fault -eq 'missing exe') { $fixture = Join-Path $work 'missing.zip' }
            Expect-Failure { & $installer }
            Assert-Installed v1.0.0
        }
    }
    Test-Case 'D01 append without expanding or rewriting existing entries' {
        $before = $state.path
        & $installer *> $null
        Assert-True ($state.path -ceq "$before;$bin") 'Existing user PATH changed'
    }
    foreach ($entry in 'exact','variant') {
        Test-Case "D02/D03 keep existing PATH - $entry" {
            $before = if ($entry -eq 'exact') { $bin } else { $bin.ToUpperInvariant() + '\' }
            $state.path = $before
            & $installer *> $null
            Assert-True ($state.path -ceq $before -and !(Read-Manifest).pathAdded) 'Duplicate PATH entry'
        }
    }
    Test-Case 'D05 conflicting command' {
        [void][IO.Directory]::CreateDirectory($env:LOCALAPPDATA)
        $other = Join-Path $env:LOCALAPPDATA flowlens.exe
        Set-Content $other 'existing'
        $env:Path = "$env:LOCALAPPDATA;$env:Path"
        $warnings = & $installer 3>&1 6>$null
        Assert-True ("$warnings" -match 'flowlens' -and (Get-Content $other) -eq 'existing') 'Conflict not reported'
    }
    Test-Case 'D04 remove only the managed entry from a reordered PATH' {
        $state.path = $null
        & $installer *> $null
        Assert-True ($state.path -ceq $bin) 'Failed to create user PATH'
        $state.path = "C:\First;$bin;%USERPROFILE%\Last"
        & $installer -Uninstall *> $null
        Assert-True ($state.path -ceq 'C:\First;%USERPROFILE%\Last') 'Lost unrelated entries'
    }
    Test-Case 'D06 repair PATH without download' {
        & $installer *> $null
        $state.path = 'C:\Other'
        $state.requests = 0
        & $installer *> $null
        Assert-True (!$state.requests -and ($state.path -split ';') -contains $bin) 'PATH repair failed'
    }
    foreach ($file in 'exe','license','manifest') {
        Test-Case "Locked $file rolls back upgrade" {
            Install-Old
            $locked = Get-Variable -Name $file -ValueOnly
            $handle = [IO.File]::Open($locked, 'Open', 'Read', 'Read')
            try { Expect-Failure { & $installer } } finally { $handle.Dispose() }
            Assert-Installed v1.0.0
        }
    }
    Test-Case 'PATH write failure rolls back upgrade' {
        Install-Old
        $state.path = 'C:\Other'
        $state.failPath = $true
        Expect-Failure { & $installer }
        Assert-Installed v1.0.0
    }
    Test-Case 'E04 uninstall after upgrade' {
        $before = $state.path
        Install-Old
        & $installer *> $null
        & $installer -Uninstall *> $null
        foreach ($path in $exe,$manifest,$license) {
            Assert-True (!(Test-Path -LiteralPath $path)) "Left behind $path"
        }
        Assert-True ($before -ceq $state.path -and ($env:Path -split ';') -notcontains $bin) 'PATH not restored'
    }
    Test-Case 'E05 repeated uninstall' {
        & $installer *> $null
        & $installer -Uninstall *> $null
        & $installer -Uninstall *> $null
    }
    Test-Case 'E06 preserve user files' {
        & $installer *> $null
        $userFile = Join-Path $bin notes.txt
        Set-Content $userFile 'keep'
        & $installer -Uninstall *> $null
        Assert-True ((Get-Content $userFile) -eq 'keep') 'User file removed'
    }
    Test-Case 'E07 keep user-owned PATH' {
        $state.path = $bin
        & $installer *> $null
        & $installer -Uninstall *> $null
        Assert-True ($state.path -ceq $bin) 'User PATH removed'
    }
    Test-Case 'E08 protect modified executable' {
        & $installer *> $null
        Set-Content $exe 'user'
        Expect-Failure { & $installer -Force }
        Expect-Failure { & $installer -Uninstall }
        Assert-True ((Get-Content $exe) -eq 'user') 'User binary lost'
    }
    Test-Case 'Preserve changes made during download' {
        Install-Old
        $state.fault = 'concurrent edit'
        Expect-Failure { & $installer }
        Assert-True ((Get-Content $exe) -eq 'user') 'Concurrent edit overwritten'
    }
    foreach ($damage in 'invalid','absent') {
        Test-Case "E09 protect files with $damage manifest" {
            & $installer *> $null
            if ($damage -eq 'invalid') { Set-Content $manifest '{}' } else { Remove-Item -LiteralPath $manifest }
            Expect-Failure { & $installer }
            try { & $installer -Uninstall *> $null } catch {}
            Assert-True ((Get-Content $exe) -eq 'v1.1.0') 'Unmanaged binary lost'
        }
    }
} finally {
    $env:LOCALAPPDATA = $originalLocal
    $env:Path = $originalPath
    Remove-Item -LiteralPath $work -Recurse -Force
}
Write-Host "Total $count, passed $($count - $failed), failed $failed"
if ($failed) { throw "$failed installer test(s) failed" }
