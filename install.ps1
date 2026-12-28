<#
.SYNOPSIS
Installs, updates or removes FlowLens for the current Windows user.
.DESCRIPTION
Run without options to install the latest stable release from GitHub.
Use -Version vX.Y.Z to select a release, including an explicit downgrade.
-Force reinstalls an intact managed copy. It never overwrites changed files.
-Uninstall removes managed files and the PATH entry added by this installer.
.EXAMPLE
.\install.ps1 -Version v0.7.4 -Force
.EXAMPLE
.\install.ps1 -Uninstall
#>

# Keep parameters, preferences and helpers local even when invoked via irm | iex.
& {
    [CmdletBinding(DefaultParameterSetName = 'Install')]
    param(
        [Parameter(ParameterSetName = 'Install')]
        [ValidateNotNullOrEmpty()][string]$Version,
        [Parameter(ParameterSetName = 'Install')][switch]$Force,
        [Parameter(ParameterSetName = 'Remove', Mandatory)][switch]$Uninstall
    )
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Off
    $ProgressPreference = 'SilentlyContinue'

    function Get-NativeArchitecture {
        # The machine environment is independent of the emulated shell's CPU.
        [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE', 'Machine')
    }

    function Test-Npcap {
        $system = if ([Environment]::Is64BitProcess) { 'System32' } else { 'Sysnative' }
        [IO.File]::Exists("$env:SystemRoot\$system\wpcap.dll") -or
            [IO.File]::Exists("$env:SystemRoot\$system\Npcap\wpcap.dll")
    }

    function Get-UserPath {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
        if ($key) {
            try { $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames') }
            finally { $key.Dispose() }
        }
    }

    function Set-UserPath([string]$Value) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            if (!$Value) {
                $key.DeleteValue('Path', $false)
            } else {
                $kind = if ($key.GetValueNames() -contains 'Path') { $key.GetValueKind('Path') } else { 'ExpandString' }
                $key.SetValue('Path', $Value, $kind)
            }
        } finally { $key.Dispose() }
        # Notify Explorer after writing the raw value, preserving REG_EXPAND_SZ.
        try {
            if (!('FlowLens.EnvironmentChange' -as [type])) {
                Add-Type -Namespace FlowLens -Name EnvironmentChange -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam,
    string setting, uint flags, uint timeout, IntPtr result);
'@
            }
            $sent = [FlowLens.EnvironmentChange]::SendMessageTimeout(
                [IntPtr]65535, 0x1a, [UIntPtr]::Zero, 'Environment', 2, 2000, [IntPtr]::Zero)
            if (!$sent.ToInt64()) { throw 'Notification timed out' }
        } catch { Write-Warning 'PATH saved. Sign out and back in if new terminals still see the old PATH.' }
    }

    function Get-UpdatedPath([string]$Value) {
        $entries = [Collections.Generic.List[string]]::new($Value.Split(';'))
        for ($i = 0; $i -lt $entries.Count; $i++) {
            $entry = [Environment]::ExpandEnvironmentVariables($entries[$i].Trim().Trim('"'))
            if ($entry.Replace('/', '\').TrimEnd('\') -eq $bin) {
                if (!$Uninstall) { return $Value }
                $entries.RemoveAt($i)
                return $entries -join ';'
            }
        }
        if ($Uninstall) { return $Value }
        if ($Value) { return "$Value;$bin" }
        return $bin
    }

    function Assert-Version($Tag) {
        if ($Tag -isnot [string] -or $Tag -cnotmatch '\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z') {
            throw 'Expected a stable FlowLens version in the form vX.Y.Z.'
        }
    }

    function Get-Sha256($Path) {
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    }

    function Save-Release {
        $asset = "flowlens-$Version-windows-$arch.zip"
        $base = "https://github.com/power4j/flowlens/releases/download/$Version"
        $zip = Join-Path $stage $asset
        $sums = Join-Path $stage 'SHA256SUMS'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
        $pattern = '^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($asset) + '$'
        $lines = @(Get-Content -LiteralPath $sums | Where-Object { $_ -cmatch $pattern })
        if ($lines.Count -ne 1) { throw "Expected one checksum for $asset in SHA256SUMS." }
        Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zip
        if ((Get-Sha256 $zip) -ne $lines[0].Substring(0, 64)) { throw "SHA256 mismatch for $asset." }

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($name in 'flowlens.exe', 'LICENSE') {
                $entries = @($archive.Entries | Where-Object { $_.FullName -ceq $name })
                if ($entries.Count -ne 1 -or !$entries[0].Length) { throw "Invalid $asset entry: $name" }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], (Join-Path $stage $name))
            }
        } finally { $archive.Dispose() }
    }

    if ($env:OS -ne 'Windows_NT' -or !$env:LOCALAPPDATA) { throw 'FlowLens requires Windows and LOCALAPPDATA.' }
    $root = Join-Path $env:LOCALAPPDATA 'FlowLens'
    $bin = Join-Path $root 'bin'
    $exe = Join-Path $bin 'flowlens.exe'
    $license = Join-Path $root 'LICENSE'
    $manifest = Join-Path $root 'install.json'
    $installed = $null
    $original = @{}
    foreach ($path in $root, $bin, $exe, $license, $manifest) {
        if ((Test-Path -LiteralPath $path) -and
            ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing to modify a link: $path"
        }
    }
    if (Test-Path -LiteralPath $manifest) {
        $original[$manifest] = Get-Sha256 $manifest
        $installed = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
        Assert-Version $installed.version
        if ($installed.architecture -notin 'x86_64','aarch64' -or $installed.pathAdded -isnot [bool] -or
            $installed.sha256 -notmatch '^[a-f0-9]{64}$' -or $installed.licenseSha256 -notmatch '^[a-f0-9]{64}$') {
            throw "Invalid FlowLens manifest: $manifest"
        }
    }
    foreach ($path in $exe, $license) {
        if (Test-Path -LiteralPath $path) {
            $expected = if ($path -eq $exe) { $installed.sha256 } else { $installed.licenseSha256 }
            if (!$installed -or (Get-Sha256 $path) -ne $expected) {
                throw "Refusing to modify an unmanaged or changed file: $path"
            }
            $original[$path] = $expected
        }
    }
    if ($Uninstall -and !$installed) { Write-Host 'FlowLens is not installed.'; return }

    $replace = $false
    if (!$Uninstall) {
        $arch = switch (Get-NativeArchitecture) {
            'AMD64' { 'x86_64' }
            'ARM64' { 'aarch64' }
            default { throw "Unsupported Windows architecture: $_" }
        }
        if (!$Version) {
            $release = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/power4j/flowlens/releases/latest'
            $Version = $release.tag_name
            Assert-Version $Version
            if ($installed -and [version]$installed.version.Substring(1) -gt [version]$Version.Substring(1)) {
                Write-Host "Keeping newer FlowLens $($installed.version)."
                $Version = $installed.version
            }
        } else { Assert-Version $Version }
        $replace = $Force -or !$installed -or $installed.version -ne $Version -or $installed.architecture -ne $arch -or
            ![IO.File]::Exists($exe) -or ![IO.File]::Exists($license)
    }

    $stage = Join-Path $root ([IO.Path]::GetRandomFileName())
    $processPath = $env:Path
    $targets = @()
    $backups = @{}
    $created = @()
    try {
        if ($replace) {
            Write-Host "Downloading and verifying FlowLens $Version ($arch)..."
            [void][IO.Directory]::CreateDirectory($stage)
            Save-Release
        }
        $userPath = Get-UserPath
        $newUserPath = $userPath
        $newProcessPath = $processPath
        if (!$Uninstall -or $installed.pathAdded) {
            $newUserPath = Get-UpdatedPath $userPath
            $newProcessPath = Get-UpdatedPath $processPath
        }
        $changePath = $userPath -cne $newUserPath
        if ($replace -or $Uninstall -or $changePath) {
            [void][IO.Directory]::CreateDirectory($stage)
            if ($replace -or $Uninstall) { $targets += $exe, $license }
            $targets += $manifest
            if (!$Uninstall) {
                if ($replace) {
                    [void][IO.Directory]::CreateDirectory($bin)
                    $installed = [pscustomobject]@{
                        version = $Version
                        architecture = $arch
                        sha256 = Get-Sha256 (Join-Path $stage 'flowlens.exe')
                        licenseSha256 = Get-Sha256 (Join-Path $stage 'LICENSE')
                        pathAdded = [bool]$installed.pathAdded
                    }
                }
                if ($changePath) { $installed.pathAdded = $true }
                $installed | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'install.json') -Encoding ASCII
            }
            foreach ($path in $targets) {
                $name = [IO.Path]::GetFileName($path)
                # Never replace a file created or changed during the download.
                if ($original.ContainsKey($path)) {
                    if ((Get-Sha256 $path) -ne $original[$path]) { throw "File changed during installation: $path" }
                    $backup = Join-Path $stage "$name.old"
                    [IO.File]::Move($path, $backup)
                    $backups[$path] = $backup
                }
                if (!$Uninstall) {
                    [IO.File]::Move((Join-Path $stage $name), $path)
                    $created += $path
                }
            }
        }
        if ($newProcessPath -cne $processPath) { $env:Path = $newProcessPath }
        if ($changePath) { Set-UserPath $newUserPath }
    } catch {
        $errorMessage = $_.Exception.Message
        try {
            $env:Path = $processPath
            foreach ($path in $created) { [IO.File]::Delete($path) }
            foreach ($path in $backups.Keys) { [IO.File]::Move($backups[$path], $path) }
        } catch {
            $recovery = $stage
            $stage = $null
            throw "$errorMessage Rollback failed. Recover files from $recovery. $_"
        }
        if ($_.Exception.GetBaseException() -is [IO.IOException]) {
            $errorMessage += ' Close any running flowlens.exe and retry.'
        }
        throw "FlowLens operation failed. $errorMessage"
    } finally {
        if ($stage -and [IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage, $true) }
    }

    if ($Uninstall) {
        foreach ($path in $bin, $root) {
            if ([IO.Directory]::Exists($path) -and ![IO.Directory]::GetFileSystemEntries($path).Length) {
                [IO.Directory]::Delete($path)
            }
        }
        Write-Host 'FlowLens uninstalled.'
        return
    }
    Write-Host "FlowLens $Version ($arch) installed at $exe"
    if ($newProcessPath -cne $processPath) { Write-Host 'Open a new terminal and run flowlens.' }
    $command = Get-Command flowlens -ErrorAction SilentlyContinue
    if ($command -and $command.Path -ne $exe) { Write-Warning "Another command takes precedence. Use $exe directly." }
    if (!(Test-Npcap)) { Write-Warning 'FlowLens requires Npcap for capture. Install it from https://npcap.com/' }
} @args
