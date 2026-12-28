#!/usr/bin/env bash
# Autor: Athan Espinoza
#
# Instala un paquete de la app (.deb, .rpm o .AppImage) en una distribución
# limpia y comprueba que arranca. Instalarlo resuelve las dependencias que
# declara: si falta alguna, o la glibc es más vieja que la de compilación,
# falla acá y no en la máquina de un usuario. Se corre como root, en un
# contenedor desechable.
#
# Uso: probar-paquete.sh <paquete>

set -euo pipefail

paquete=$(realpath "${1:?falta el paquete}")

case "$paquete" in
  *.deb | *.AppImage)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq xvfb xauth dbus-x11 >/dev/null
    if [[ "$paquete" == *.deb ]]; then
      apt-get install -y -qq "$paquete" >/dev/null
      app=ellkan-desktop
    else
      # El AppImage trae WebKitGTK, pero no lo que todo escritorio ya tiene.
      apt-get install -y -qq libegl1 libgl1 libgles2 libfontconfig1 libharfbuzz0b libfribidi0 >/dev/null
      chmod +x "$paquete"
      # En un contenedor no hay FUSE: se ejecuta desempaquetado.
      export APPIMAGE_EXTRACT_AND_RUN=1
      app=$paquete
    fi
    ;;
  *.rpm)
    dnf install -y -q xorg-x11-server-Xvfb xorg-x11-xauth dbus-x11 dbus-daemon "$paquete" >/dev/null
    app=ellkan-desktop
    ;;
  *) echo "formato no reconocido: $paquete" >&2; exit 1 ;;
esac

if [[ "$paquete" != *.AppImage ]]; then
  for bin in ellkan-desktop ellkan_askpass ellkan_nm_host; do
    command -v "$bin" >/dev/null || { echo "el paquete no instaló $bin" >&2; exit 1; }
  done
fi

datos=$(mktemp -d)
export XDG_DATA_HOME="$datos/datos" ELLKAN_CONFIG_DIR="$datos/config"
mkdir -p "$XDG_DATA_HOME" "$ELLKAN_CONFIG_DIR"

# La app no termina sola: si a los 30 s sigue viva, arrancó (`timeout` sale 124).
codigo=0
xvfb-run -a dbus-run-session -- timeout 30 "$app" >"$datos/app.log" 2>&1 || codigo=$?
tail -40 "$datos/app.log"
if [ "$codigo" -ne 124 ]; then
  echo "la app salió sola con código $codigo" >&2
  exit 1
fi
echo "OK: $(basename "$paquete") se instala y arranca"
