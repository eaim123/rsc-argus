#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

VERSION="${1:-0.1.1}"
PKG="rsc-argus"
MAINTAINER="${MAINTAINER:-RSC <noreply@example.com>}"
STAGE="packaging/${PKG}_${VERSION}_amd64"

command -v dpkg-deb >/dev/null || { echo "Falta dpkg-deb" >&2; exit 1; }
[ -d dist/rsc-argus ] || { echo "No existe dist/rsc-argus. Ejecute pyinstaller primero." >&2; exit 1; }

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/opt/rsc-argus" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/pixmaps"

cp -r dist/rsc-argus/. "$STAGE/opt/rsc-argus/"
find "$STAGE/opt/rsc-argus" -type d -exec chmod 755 {} +
find "$STAGE/opt/rsc-argus" -type f -exec chmod 644 {} +
chmod 755 "$STAGE/opt/rsc-argus/rsc-argus"

install -m 644 assets/argus-icon.png "$STAGE/usr/share/pixmaps/$PKG.png"

cat > "$STAGE/usr/bin/$PKG" <<'WRAPPER'
#!/bin/sh
cd /opt/rsc-argus
exec ./rsc-argus "$@"
WRAPPER
chmod 755 "$STAGE/usr/bin/$PKG"

cat > "$STAGE/usr/share/applications/$PKG.desktop" <<'DESKTOP'
[Desktop Entry]
Version=1.0
Type=Application
Name=RSC Argus
Comment=Laboratorio de evaluacion de seguridad web
Exec=rsc-argus
Icon=rsc-argus
Terminal=false
Categories=Security;Network;
DESKTOP
chmod 644 "$STAGE/usr/share/applications/$PKG.desktop"

SIZE_KB="$(du -sk "$STAGE/opt" "$STAGE/usr" | awk '{sum+=$1} END {print sum}')"
cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: amd64
Depends: libc6
Recommends: libxcb-cursor0
Installed-Size: $SIZE_KB
Maintainer: $MAINTAINER
Description: RSC Argus, laboratorio de evaluacion de seguridad web
 RSC Argus es una aplicacion grafica para evaluaciones de seguridad
 web con el motor Nikto. No incluye lista de objetivos restringida:
 evalua cualquier sitio que se le indique. Uselo unicamente en sitios
 propios o con autorizacion explicita del responsable.
CONTROL

find "$STAGE" -type d -exec chmod 755 {} +
dpkg-deb --build --root-owner-group "$STAGE" "${PKG}_${VERSION}_amd64.deb"

echo
echo "Listo: $(pwd)/${PKG}_${VERSION}_amd64.deb"
