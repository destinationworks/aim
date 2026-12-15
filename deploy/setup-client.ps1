param(
    [Parameter(Mandatory = $true)][string]$CaCert,
    [Parameter(Mandatory = $true)][string]$KeyFile,
    [string]$Url = "https://aim.example.internal:11460/aim",
    [string]$CryptoPolicy = "pqc",
    [string]$ClientCert = "",
    [string]$ClientKey = "",
    [string]$TrustManifest = "",
    [string]$TrustSigningPub = "",
    [string]$AimExe = ""
)

$ErrorActionPreference = "Stop"

$ConfDir = Join-Path $env:APPDATA "aim"
New-Item -ItemType Directory -Force -Path $ConfDir | Out-Null

# Resolve the current user's SID and SYSTEM (*S-1-5-18) to avoid locale or domain name ambiguity.
$UserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

icacls $ConfDir /inheritance:r /grant:r "*${UserSid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls failed securing directory $ConfDir"
}

$DestCa = Join-Path $ConfDir "ca.crt"
$KeyName = if ($KeyFile.EndsWith(".sealed")) { "host.key.sealed" } else { "host.key" }
$DestKey = Join-Path $ConfDir $KeyName
Copy-Item -Force -Path $CaCert -Destination $DestCa
Copy-Item -Force -Path $KeyFile -Destination $DestKey

$CaDir = Split-Path -Parent $CaCert
if (-not $CaDir) { $CaDir = "." }
$ExplicitTrustFiles = $false
if ($TrustManifest -or $TrustSigningPub) {
    if (-not $TrustManifest -or -not $TrustSigningPub) {
        throw "TrustManifest and TrustSigningPub must both be specified together"
    }
    $ExplicitTrustFiles = $true
} else {
    $TrustManifest = Join-Path $CaDir "ca-trust-manifest.json"
    $TrustSigningPub = Join-Path $CaDir "ca-trust-signing.pub.json"
}

$HasManifest = Test-Path -Path $TrustManifest -PathType Leaf
$HasPub = Test-Path -Path $TrustSigningPub -PathType Leaf
if ($HasManifest -and $HasPub) {
    $DestManifest = Join-Path $ConfDir "ca-trust-manifest.json"
    $DestPub = Join-Path $ConfDir "ca-trust-signing.pub.json"
    Copy-Item -Force -Path $TrustManifest -Destination $DestManifest
    Copy-Item -Force -Path $TrustSigningPub -Destination $DestPub
    icacls $DestManifest /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed securing $DestManifest"
    }
    icacls $DestPub /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed securing $DestPub"
    }
} elseif ($ExplicitTrustFiles -or $HasManifest -or $HasPub) {
    throw "Incomplete or missing dual-signed trust manifest companion files ($TrustManifest, $TrustSigningPub)"
} elseif ($CryptoPolicy.Trim().ToLowerInvariant() -in @("cnsa2-strict", "cnsa2")) {
    throw "$CryptoPolicy requires ca-trust-manifest.json and ca-trust-signing.pub.json next to $CaCert (or pass -TrustManifest and -TrustSigningPub)"
}

$InitArgs = @("init", "--force", "--url", $Url, "--ca-cert", $DestCa, "--key-file", $DestKey, "--crypto-policy", $CryptoPolicy)
if ($ClientCert -or $ClientKey) {
    if (-not $ClientCert -or -not $ClientKey) {
        throw "ClientCert and ClientKey must both be specified together"
    }
    $DestClientCert = Join-Path $ConfDir "client.crt"
    $DestClientKey = Join-Path $ConfDir "client.key"
    Copy-Item -Force -Path $ClientCert -Destination $DestClientCert
    Copy-Item -Force -Path $ClientKey -Destination $DestClientKey
    icacls $DestClientCert /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
    icacls $DestClientKey /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
    $InitArgs += @("--client-cert", $DestClientCert, "--client-key", $DestClientKey)
}

icacls $DestCa /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls failed securing $DestCa"
}

icacls $DestKey /inheritance:r /grant:r "*${UserSid}:F" "*S-1-5-18:F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "icacls failed securing $DestKey"
}

if (-not $AimExe) {
    $RepoDir = Resolve-Path (Join-Path $PSScriptRoot "..") -ErrorAction SilentlyContinue
    if ($RepoDir -and (Test-Path (Join-Path $RepoDir "Cargo.toml"))) {
        cargo build --release --locked --manifest-path (Join-Path $RepoDir "Cargo.toml") -p aim
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed"
        }
        $BinDir = Join-Path $env:LOCALAPPDATA "Programs\aim"
        New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
        $AimExe = Join-Path $BinDir "aim.exe"
        Copy-Item -Force -Path (Join-Path $RepoDir "target\release\aim.exe") -Destination $AimExe
    } else {
        $Found = Get-Command aim.exe -ErrorAction SilentlyContinue
        if (-not $Found) {
            throw "aim.exe not found on PATH and Cargo workspace not available"
        }
        $AimExe = $Found.Source
    }
}

& $AimExe @InitArgs
if ($LASTEXITCODE -ne 0) { throw "aim init failed" }
& $AimExe health
if ($LASTEXITCODE -ne 0) { throw "aim health failed" }
& $AimExe status
if ($LASTEXITCODE -ne 0) { throw "aim status failed" }
