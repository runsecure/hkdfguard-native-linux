<#
.SYNOPSIS
    Downloads installer ISOs for the vTPM test distributions, checks their
    published checksums, and creates one Generation 2 Hyper-V VM per
    distribution with Secure Boot and a vTPM, ready to install.

.DESCRIPTION
    Run on the Hyper-V host, elevated. One distribution per family:

      ubuntu-2404       Debian family   tpm2-tss 4.x, AppArmor
      alma-9            Red Hat family  tpm2-tss 3.2, SELinux
      opensuse-leap-16  SUSE family     libtss2-* packaging, SELinux
      rhel-9            Red Hat         RHEL 9 itself (ISO supplied by you)
      rhel-10           Red Hat         RHEL 10 itself (ISO supplied by you)

    Red Hat's ISOs need a Red Hat login to download, so the script cannot
    fetch them. Download them yourself from access.redhat.com into
    -IsoFolder, keeping Red Hat's file names (rhel-<version>-x86_64-boot.iso
    or -dvd.iso). The script picks the newest one for each major version,
    preferring a DVD ISO over a boot ISO. It prints the ISO's SHA-256 for
    you to compare with the checksum on the Red Hat download page; it cannot
    check that itself. A boot ISO installs over the network, so register the
    system with your Red Hat account in the installer. RHEL 10 needs a host
    CPU with x86-64-v3.

    For each distribution it:

      1. finds the newest ISO from the distribution's own checksum file or
         directory listing (no point-release numbers are hardcoded),
         downloads it with curl.exe (resumable), and checks its published
         SHA-256 or SHA-512 hash;
      2. creates a Generation 2 VM with a fixed 2048 MB of RAM (dynamic
         memory off), 2 vCPUs and a dynamically expanding VHDX;
      3. turns on Secure Boot with the "Microsoft UEFI Certificate Authority"
         template, adds a local key protector and enables the vTPM;
      4. attaches the ISO and boots from it first.

    VMs are left off unless -Start is given. Install each OS through the VM's
    console, then run Enable-HyperVTpm.ps1 on them: the vTPM is already on, so
    it only starts each VM, takes the pre-hkdfguard checkpoint and prints the
    address for run-remote.sh.

    Safe to rerun: an ISO already downloaded is kept if its hash matches, and
    an existing VM with the same name is left alone.

.PARAMETER Distro
    The distributions to set up. Default: all five.

.PARAMETER IsoFolder
    Folder the ISOs are downloaded to. Default: the current user's Downloads
    folder (%USERPROFILE%\Downloads). Elevate as yourself, not a separate
    admin account, or this resolves to that account's Downloads.

.PARAMETER Root
    Folder for virtual disks (Root\vhd) and VM configuration (Root\vm).
    Default: C:\HyperV\hkdfguard-vtpm.

.PARAMETER SwitchName
    The virtual switch to connect to. Default: "Default Switch" (NAT).

.PARAMETER NamePrefix
    Prefix for VM names. Default: "hkdf-", giving e.g. hkdf-ubuntu-2404.

.PARAMETER DiskSizeGB
    Maximum size of each dynamically expanding VHDX. Default: 40.

.PARAMETER ProcessorCount
    vCPUs per VM. Default: 2.

.PARAMETER DownloadOnly
    Download and verify the ISOs; create no VMs.

.PARAMETER Start
    Start each VM after creating it.

.EXAMPLE
    .\New-HyperVTestVms.ps1

.EXAMPLE
    .\New-HyperVTestVms.ps1 -Distro alma-9 -Start
#>
#Requires -RunAsAdministrator
param(
    [ValidateSet("ubuntu-2404", "alma-9", "opensuse-leap-16", "rhel-9", "rhel-10")]
    [string[]]$Distro = @("ubuntu-2404", "alma-9", "opensuse-leap-16", "rhel-9", "rhel-10"),
    [string]$IsoFolder = (Join-Path $env:USERPROFILE "Downloads"),
    [string]$Root = "C:\HyperV\hkdfguard-vtpm",
    [string]$SwitchName = "Default Switch",
    [string]$NamePrefix = "hkdf-",
    [ValidateRange(16, 2048)][int]$DiskSizeGB = 40,
    [ValidateRange(1, 64)][int]$ProcessorCount = 2,
    [switch]$DownloadOnly,
    [switch]$Start
)
$ErrorActionPreference = "Stop"
$MemoryBytes = 2048MB

# --- helpers -----------------------------------------------------------------

function Get-RemoteText([string]$Url) {
    $out = & curl.exe -fsSL --retry 3 $Url
    if ($LASTEXITCODE -ne 0) { throw "curl failed ($LASTEXITCODE) fetching $Url" }
    return ($out -join "`n")
}

# Reads GNU ("<hash> *name" / "<hash>  name") and BSD ("SHA256 (name) = <hash>")
# checksum lines into a name -> hash table.
function ConvertFrom-ChecksumText([string]$Text) {
    $map = @{}
    foreach ($line in $Text -split "`n") {
        $line = $line.Trim()
        if ($line -match '^SHA(?:256|512) \((?<n>[^)]+)\) = (?<h>[0-9a-fA-F]+)$') {
            $map[$Matches.n] = $Matches.h.ToLower()
        } elseif ($line -match '^(?<h>[0-9a-fA-F]{64,128})\s+\*?(?<n>\S+)$') {
            $map[$Matches.n] = $Matches.h.ToLower()
        }
    }
    return $map
}

# From a checksum file, picks the file whose name matches $Pattern (which
# captures the version as (?<v>...)) with the highest version.
function Select-NewestFromChecksums([string]$BaseUrl, [string]$SumsName, [string]$Pattern) {
    $sums = ConvertFrom-ChecksumText (Get-RemoteText "$BaseUrl/$SumsName")
    $best = $null
    foreach ($name in $sums.Keys) {
        if ($name -match $Pattern) {
            $v = [version]$Matches.v
            if (-not $best -or $v -gt $best.Version) {
                $best = @{ Version = $v; FileName = $name }
            }
        }
    }
    if (-not $best) { throw "No file matching '$Pattern' in $BaseUrl/$SumsName" }
    return @{
        Url       = "$BaseUrl/$($best.FileName)"
        FileName  = $best.FileName
        Hash      = $sums[$best.FileName]
        Algorithm = "SHA256"
    }
}

function Resolve-Iso([string]$Key) {
    switch ($Key) {
        "ubuntu-2404" {
            return Select-NewestFromChecksums "https://releases.ubuntu.com/24.04" "SHA256SUMS" `
                '^ubuntu-(?<v>24\.04(?:\.\d+)*)-live-server-amd64\.iso$'
        }
        "alma-9" {
            return Select-NewestFromChecksums "https://repo.almalinux.org/almalinux/9/isos/x86_64" "CHECKSUM" `
                '^AlmaLinux-(?<v>9\.\d+)-x86_64-minimal\.iso$'
        }
        "opensuse-leap-16" {
            $base = "https://download.opensuse.org/distribution/leap/16.0/offline"
            $listing = Get-RemoteText "$base/"
            $name = [regex]::Matches($listing, 'href="\./(Leap-16\.0-offline-installer-x86_64-Build([\d.]+)\.install\.iso)"') |
                Sort-Object { [version]$_.Groups[2].Value } -Descending |
                ForEach-Object { $_.Groups[1].Value } | Select-Object -First 1
            if (-not $name) { throw "No Leap 16.0 offline installer ISO listed at $base/" }
            $hash = (ConvertFrom-ChecksumText (Get-RemoteText "$base/$name.sha512"))[$name]
            if (-not $hash) { throw "No SHA-512 for $name in $base/$name.sha512" }
            return @{ Url = "$base/$name"; FileName = $name; Hash = $hash; Algorithm = "SHA512" }
        }
        { $_ -in "rhel-9", "rhel-10" } {
            $major = $Key.Substring(5)
            $pick = Get-ChildItem -Path $IsoFolder -Filter "rhel-$major.*-x86_64-*.iso" -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match "^rhel-(?<v>$major\.\d+)-x86_64-(?<kind>dvd|boot)\.iso$" } |
                Sort-Object @{ Expression = { [version]([regex]::Match($_.Name, '^rhel-([\d.]+)-').Groups[1].Value) }; Descending = $true },
                            @{ Expression = { $_.Name -like '*-dvd.iso' }; Descending = $true } |
                Select-Object -First 1
            if (-not $pick) {
                throw "No rhel-$major.<minor>-x86_64-dvd.iso or -boot.iso in $IsoFolder. Download it from access.redhat.com (needs a Red Hat login)."
            }
            return @{ LocalPath = $pick.FullName; FileName = $pick.Name; Hash = $null; Algorithm = "SHA256" }
        }
    }
    throw "Unknown distribution '$Key'"
}

function Get-VerifiedIso([hashtable]$Iso, [string]$Folder) {
    if ($Iso.LocalPath) {
        # Supplied by the user; nothing published here to check it against.
        $sha = (Get-FileHash $Iso.LocalPath -Algorithm SHA256).Hash.ToLower()
        Write-Host "  using $($Iso.LocalPath)"
        Write-Host "  SHA-256 $sha  (compare with the Red Hat download page)"
        return $Iso.LocalPath
    }
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    $path = Join-Path $Folder $Iso.FileName

    if (Test-Path $path) {
        Write-Host "  checking existing $($Iso.FileName)"
        if ((Get-FileHash $path -Algorithm $Iso.Algorithm).Hash.ToLower() -eq $Iso.Hash) {
            Write-Host "  hash OK"
            return $path
        }
        Write-Warning "  hash mismatch on the existing file; downloading again"
        Remove-Item $path -Force
    }

    $partial = "$path.partial"
    Write-Host "  downloading $($Iso.Url)"
    & curl.exe -fL --retry 5 --retry-delay 5 -C - -o $partial $Iso.Url
    if ($LASTEXITCODE -ne 0) { throw "curl failed ($LASTEXITCODE) downloading $($Iso.Url)" }

    $actual = (Get-FileHash $partial -Algorithm $Iso.Algorithm).Hash.ToLower()
    if ($actual -ne $Iso.Hash) {
        Remove-Item $partial -Force
        throw "$($Iso.Algorithm) mismatch for $($Iso.FileName): expected $($Iso.Hash), got $actual. Deleted."
    }
    Write-Host "  $($Iso.Algorithm) OK"
    Move-Item $partial $path
    return $path
}

function New-TestVm([string]$Name, [string]$IsoPath) {
    if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
        Write-Host "  VM $Name already exists; left unchanged"
        return
    }
    $vhdDir = Join-Path $Root "vhd"
    $vmDir  = Join-Path $Root "vm"
    New-Item -ItemType Directory -Force -Path $vhdDir, $vmDir | Out-Null
    $vhd = Join-Path $vhdDir "$Name.vhdx"
    if (Test-Path $vhd) { throw "$vhd exists but no VM named $Name does; remove or rename it first" }

    Write-Host "  creating VM $Name (2048 MB fixed, $ProcessorCount vCPU, $DiskSizeGB GB disk)"
    New-VM -Name $Name -Generation 2 -MemoryStartupBytes $MemoryBytes `
        -NewVHDPath $vhd -NewVHDSizeBytes ($DiskSizeGB * 1GB) `
        -SwitchName $SwitchName -Path $vmDir | Out-Null
    Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false -StartupBytes $MemoryBytes
    Set-VMProcessor -VMName $Name -Count $ProcessorCount
    Set-VM -Name $Name -AutomaticCheckpointsEnabled $false

    $dvd = Add-VMDvdDrive -VMName $Name -Path $IsoPath -Passthru
    Set-VMFirmware -VMName $Name -EnableSecureBoot On `
        -SecureBootTemplate MicrosoftUEFICertificateAuthority -FirstBootDevice $dvd

    Write-Host "  adding a local key protector and enabling the vTPM"
    Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector
    Enable-VMTPM -VMName $Name

    if ($Start) {
        Write-Host "  starting"
        Start-VM -Name $Name
    }
}

# --- main ----------------------------------------------------------------------

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
    throw "curl.exe not found (it ships with Windows 10 1803 and later)"
}
if (-not $DownloadOnly -and -not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "No virtual switch named '$SwitchName'. Pass -SwitchName with one from Get-VMSwitch."
}

$created = @()
$failed  = @()
foreach ($key in $Distro) {
    Write-Host "== $key"
    try {
        $iso = Resolve-Iso $key
        Write-Host "  $($iso.FileName)"
        $isoPath = Get-VerifiedIso $iso $IsoFolder
        if (-not $DownloadOnly) {
            $name = "$NamePrefix$key"
            New-TestVm $name $isoPath
            $created += $name
        }
    } catch {
        Write-Warning "  $key failed: $($_.Exception.Message)"
        $failed += $key
    }
}

Write-Host ""
if ($created) {
    Write-Host "VMs: $($created -join ', ')"
    Write-Host "Install each OS from its console (vmconnect localhost <name>). In each guest:"
    Write-Host "  - install tpm2-tools and the Hyper-V KVP daemon (hyperv-daemons / linux-cloud-tools)"
    Write-Host "  - make an ordinary user and add it to the tss group"
    Write-Host "Then eject the ISOs and take the baseline checkpoint:"
    Write-Host "  Get-VMDvdDrive -VMName $($created -join ',') | Set-VMDvdDrive -Path `$null"
    Write-Host "  .\scripts\hardware-tests\Enable-HyperVTpm.ps1 -VMName $($created -join ',')"
}
if ($failed) {
    Write-Warning "Failed: $($failed -join ', ')"
    exit 1
}
