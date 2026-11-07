<#
  Fait confiance au certificat de signature d'UNTECH Total Security sur cet ordinateur.

  Le certificat d'UNTECH est auto-signé : Windows ne le connaît pas. Ce script l'ajoute aux
  « Autorités de certification racines de confiance » et aux « Éditeurs approuvés » de l'ordinateur.
  Windows affiche alors « UNTECH Total Security » comme éditeur vérifié. Ce certificat ne sert qu'à la
  signature de code.

  Utilisation (PowerShell en administrateur, dans le dossier du script) :
      .\faire-confiance-untech.ps1            ajoute la confiance
      .\faire-confiance-untech.ps1 -Retirer   la retire
#>
param([switch]$Retirer)
$ErrorActionPreference = 'Stop'
$attendu = '362A2DBC65FF550C7B1156D10B6CB93FC4E3D402'
$fichier = Join-Path $PSScriptRoot 'untech-signature.cer'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Relancez PowerShell en tant qu'administrateur." -ForegroundColor Red; exit 1
}
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($fichier)
if ($cert.Thumbprint -ne $attendu) {
    Write-Host "Empreinte inattendue ($($cert.Thumbprint)) : fichier modifié, opération annulée." -ForegroundColor Red; exit 1
}
foreach ($magasin in 'Root', 'TrustedPublisher') {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store($magasin, 'LocalMachine')
    $store.Open('ReadWrite')
    if ($Retirer) { $store.Remove($cert) } else { $store.Add($cert) }
    $store.Close()
}
if ($Retirer) {
    Write-Host "Confiance retirée pour « $($cert.Subject) »." -ForegroundColor Yellow
} else {
    Write-Host "Cet ordinateur fait maintenant confiance aux logiciels signés par UNTECH Total Security." -ForegroundColor Green
    Write-Host "Empreinte : $($cert.Thumbprint) – valable jusqu'au $($cert.NotAfter.ToString('dd/MM/yyyy'))"
}
