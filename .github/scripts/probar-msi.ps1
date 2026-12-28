# Autor: Athan Espinoza
#
# Instala el MSI recién compilado, comprueba que la app arranque y que se
# desinstale, y revisa el contenido del ZIP portable. Pensado para la máquina
# desechable del CI (instala de verdad): no correrlo en un equipo con Ellkan.

param([Parameter(Mandatory)][string]$Carpeta)

$ErrorActionPreference = 'Stop'

$msi = (Get-Item (Join-Path $Carpeta '*.msi')).FullName
$log = Join-Path $env:RUNNER_TEMP 'msi.log'

function Invoke-Msi([string]$Accion) {
    $p = Start-Process msiexec -ArgumentList $Accion, "`"$msi`"", '/qn', '/l*v', "`"$log`"" -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        Get-Content $log -Tail 40
        throw "msiexec $Accion falló con código $($p.ExitCode)"
    }
}

Invoke-Msi '/i'

$exe = Get-ChildItem $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:LOCALAPPDATA\Programs" -Recurse -Depth 1 -Filter ellkan-desktop.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $exe) { throw 'el MSI no dejó ellkan-desktop.exe instalado' }
foreach ($nombre in 'ellkan_askpass.exe', 'ellkan_nm_host.exe') {
    if (-not (Test-Path (Join-Path $exe.DirectoryName $nombre))) { throw "falta $nombre junto a la app" }
}

# Datos en una carpeta temporal; la app no termina sola.
$env:APPDATA = Join-Path $env:RUNNER_TEMP 'msi-datos'
$env:ELLKAN_CONFIG_DIR = Join-Path $env:RUNNER_TEMP 'msi-config'
New-Item -ItemType Directory -Force $env:APPDATA, $env:ELLKAN_CONFIG_DIR | Out-Null
$app = Start-Process $exe.FullName -PassThru
Start-Sleep 15
if ($app.HasExited) { throw "la app instalada salió sola con código $($app.ExitCode)" }
Stop-Process -Id $app.Id -Force
$app.WaitForExit()

Invoke-Msi '/x'
if (Test-Path $exe.FullName) { throw 'la desinstalación dejó el ejecutable' }

$zip = (Get-Item (Join-Path $Carpeta '*portable.zip')).FullName
$portable = Join-Path $env:RUNNER_TEMP 'portable'
Expand-Archive $zip $portable -Force
foreach ($nombre in 'ellkan-desktop.exe', 'ellkan_askpass.exe', 'ellkan_nm_host.exe', 'LICENSE', 'THIRD-PARTY-NOTICES.md') {
    if (-not (Test-Path (Join-Path $portable $nombre))) { throw "el ZIP portable no trae $nombre" }
}

Write-Host 'OK: el MSI se instala, arranca y se desinstala; el portable está completo'
