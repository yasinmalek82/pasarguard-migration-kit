#!/usr/bin/env bash
set -euo pipefail

destdir=${DESTDIR:-}

if [[ ${EUID} -ne 0 && -z ${destdir} ]]; then
  echo "Run this uninstaller as root: sudo ./uninstall.sh" >&2
  exit 1
fi

rm -f \
  "${destdir}/usr/local/bin/pasarguard-preflight" \
  "${destdir}/usr/local/bin/pasarguard-pilot-migrate" \
  "${destdir}/usr/local/bin/pasarguard-bulk-migrate" \
  "${destdir}/usr/local/bin/pasarguard-gateway-build" \
  "${destdir}/usr/local/bin/pasarguard-gateway-verify" \
  "${destdir}/usr/local/bin/pasarguard-manager"
rm -rf "${destdir}/opt/pasarguard-migration-kit"

echo "PasarGuard Migration Kit removed."
echo "Migration journals, database backups and Nginx configuration were not touched."
