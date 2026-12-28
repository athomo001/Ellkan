# Autor: Athan Espinoza
#
# Instala el MSIX sin firmar, comprueba que la app arranque y lo quita. Sólo
# para la máquina desechable del CI (necesita administrador).

param([Parameter(Mandatory)][string]$Paquete)

$ErrorActionPreference = 'Stop'

Add-AppxPackage -Path (Resolve-Path $Paquete) -AllowUnsigned
$instalado = Get-AppxPackage -Name Ellkan
if (-not $instalado) { throw 'el MSIX no quedó registrado' }
try {
    $app = Start-Process (Join-Path $instalado.InstallLocation 'ellkan-desktop.exe') -PassThru
    Start-Sleep 15
    if ($app.HasExited) { throw "la app del MSIX salió sola con código $($app.ExitCode)" }
    Stop-Process -Id $app.Id -Force
    $app.WaitForExit()
} finally {
    Remove-AppxPackage -Package $instalado.PackageFullName
}
Write-Host 'OK: el MSIX se instala y arranca'
