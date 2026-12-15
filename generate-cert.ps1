# Home Network Security Scanner - Self-signed certificate generator
#
# Generates a self-signed TLS certificate and private key for the local
# Python Agent so GitHub Pages (HTTPS) can connect to it without mixed-content
# blocking.
#
# Usage (PowerShell):
#   .\generate-cert.ps1 -HostName "10.249.139.82"
#   .\generate-cert.ps1 -HostName "DESKTOP-2065UKE"
#
# Then start the agent:
#   py agent.py --lan --https
#
# Browsers will show a "Not secure" warning for the self-signed certificate.
# Click Advanced / Proceed to continue. The certificate is valid for 2 years.

param(
  [string]$HostName = $(hostname),
  [string]$CertFile = "agent-cert.pem",
  [string]$KeyFile  = "agent-key.pem",
  [int]   $Years    = 2
)

$ErrorActionPreference = "Stop"

Write-Host "Generating self-signed certificate for $HostName ..." -ForegroundColor Cyan

# 1. Create self-signed certificate in the Windows cert store
$cert = New-SelfSignedCertificate `
  -DnsName $HostName, "localhost" `
  -CertStoreLocation Cert:\CurrentUser\My `
  -KeyExportPolicy Exportable `
  -KeySpec KeyExchange `
  -KeyLength 2048 `
  -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddYears($Years) `
  -FriendlyName "HNS Agent ($HostName)"

# 2. Export the public certificate as DER, then convert to PEM
$cerPath = "$env:TEMP\hns-agent-cert-$($cert.Thumbprint).cer"
Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null

$der = [System.IO.File]::ReadAllBytes($cerPath)
$b64 = [Convert]::ToBase64String($der, [System.Base64FormattingOptions]::InsertLineBreaks)
$pemCert = "-----BEGIN CERTIFICATE-----`n" + $b64 + "`n-----END CERTIFICATE-----"
[System.IO.File]::WriteAllText($CertFile, $pemCert)
Remove-Item $cerPath -ErrorAction SilentlyContinue

# 3. Export PFX (cert + private key), then extract the key as PEM PKCS#1
$pfxPath = "$env:TEMP\hns-agent-key-$($cert.Thumbprint).pfx"
$pwd = ConvertTo-SecureString -String "HNS" -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pwd | Out-Null

# Load PFX and extract RSA private key (key must be marked exportable)
$pfxCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
  $pfxPath, "HNS",
  [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
$rsa = $pfxCert.PrivateKey
$params = $rsa.ExportParameters($true)

# Build DER-encoded PKCS#1 RSAPrivateKey SEQUENCE
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)

function Write-DerLength($val) {
  if ($val -lt 128) { $script:bw.Write([byte]$val) }
  else {
    $bytes = New-Object byte[] 4
    $i = 0
    while ($val -gt 0) { $bytes[$i++] = [byte]($val -band 0xFF); $val = [int]($val -shr 8) }
    $script:bw.Write([byte](0x80 -bor $i))
    for ($j = $i - 1; $j -ge 0; $j--) { $script:bw.Write($bytes[$j]) }
  }
}

function Write-DerInt($bytes) {
  $b = $bytes
  # Strip leading zero bytes
  while ($b.Length -gt 1 -and $b[0] -eq 0) { $b = $b[1..($b.Length - 1)] }
  # Prepend 0x00 if high bit set
  if ($b[0] -band 0x80) {
    $nb = New-Object byte[] ($b.Length + 1)
    [System.Array]::Copy($b, 0, $nb, 1, $b.Length)
    $b = $nb
  }
  $script:bw.Write([byte]0x02)
  Write-DerLength $b.Length
  $script:bw.Write($b)
}

# Outer SEQUENCE placeholder
$seqStart = $ms.Position
$bw.Write([byte]0x30)
$lenPos = $ms.Position
$bw.Write([byte]0)

# Version (INTEGER 0)
$bw.Write([byte]0x02)
$bw.Write([byte]0x01)
$bw.Write([byte]0x00)

# Modulus, PublicExponent, PrivateExponent, P, Q, DP, DQ, InverseQ
Write-DerInt $params.Modulus
Write-DerInt $params.Exponent
Write-DerInt $params.D
Write-DerInt $params.P
Write-DerInt $params.Q
Write-DerInt $params.DP
Write-DerInt $params.DQ
Write-DerInt $params.InverseQ

# Go back and fill in SEQUENCE length
$seqEnd = $ms.Position
$seqLen = [int]($seqEnd - $seqStart - 2)
$ms.Position = $lenPos
Write-DerLength $seqLen
$ms.Position = $seqEnd

$derKey = $ms.ToArray()
$bw.Close()
$ms.Close()

$keyB64 = [Convert]::ToBase64String($derKey, [System.Base64FormattingOptions]::InsertLineBreaks)
$pemKey = "-----BEGIN RSA PRIVATE KEY-----`n" + $keyB64 + "`n-----END RSA PRIVATE KEY-----"
[System.IO.File]::WriteAllText($KeyFile, $pemKey)

# Clean up PFX and cert from Windows store
Remove-Item $pfxPath -ErrorAction SilentlyContinue
try {
  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("My", [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
  $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
  $store.Remove($cert)
  $store.Close()
} catch { /* best effort */ }

# Compute SHA-256 fingerprint
$fingerprintBytes = [System.Security.Cryptography.SHA256]::Create().ComputeHash($der)
$fingerprint = ($fingerprintBytes | ForEach-Object { $_.ToString("X2") }) -join ":"

Write-Host "Certificate written to: $CertFile" -ForegroundColor Green
Write-Host "Private key written to: $KeyFile" -ForegroundColor Green
Write-Host "SHA-256 fingerprint:    $fingerprint" -ForegroundColor Green
Write-Host ""
Write-Host "Next step: py agent.py --lan --https" -ForegroundColor Yellow
Write-Host "Then open: https://$HostName:5000/   (accept the self-signed cert warning)" -ForegroundColor Yellow
