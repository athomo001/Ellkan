# Autor: Athan Espinoza
#
# Arma el MSIX (sin firmar) a partir del ZIP portable ya compilado.
#
# Uso: .\crear-msix.ps1 -Zip ellkan-desktop-portable.zip -Version X.Y.Z -Destino Ellkan.msix

param(
    [Parameter(Mandatory)][string]$Zip,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][string]$Destino
)

$ErrorActionPreference = 'Stop'

$makeappx = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\makeappx.exe" |
    Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
if (-not $makeappx) { throw 'no se encontró makeappx.exe (instalá el SDK de Windows)' }

$carpeta = Join-Path ([IO.Path]::GetTempPath()) "ellkan-msix-$PID"
Remove-Item $carpeta -Recurse -Force -ErrorAction SilentlyContinue
try {
    Expand-Archive $Zip $carpeta
    New-Item -ItemType Directory (Join-Path $carpeta 'Assets') | Out-Null
    $iconos = Join-Path $PSScriptRoot '..\..\src-tauri\icons'
    foreach ($icono in 'StoreLogo.png', 'Square150x150Logo.png', 'Square44x44Logo.png') {
        Copy-Item (Join-Path $iconos $icono) (Join-Path $carpeta 'Assets')
    }
    $manifiesto = Get-Content (Join-Path $PSScriptRoot 'AppxManifest.xml') -Raw -Encoding utf8
    Set-Content (Join-Path $carpeta 'AppxManifest.xml') $manifiesto.Replace('{VERSION}', $Version) -Encoding utf8

    & $makeappx.FullName pack /o /d $carpeta /p $Destino
    if ($LASTEXITCODE -ne 0) { throw "makeappx falló con código $LASTEXITCODE" }
} finally {
    Remove-Item $carpeta -Recurse -Force -ErrorAction SilentlyContinue
}
