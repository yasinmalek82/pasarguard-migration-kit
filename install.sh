#!/usr/bin/env bash
set -euo pipefail

destdir=${DESTDIR:-}

if [[ ${EUID} -ne 0 && -z ${destdir} ]]; then
  echo "Run this installer as root: sudo ./install.sh" >&2
  exit 1
fi

for command in python3 install; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Required command not found: ${command}" >&2
    exit 1
  fi
done

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
install_root=${destdir}/opt/pasarguard-migration-kit
bin_dir=${destdir}/usr/local/bin

for required in \
  VERSION LICENSE README.md \
  bin/pasarguard_preflight.py \
  bin/pasarguard_pilot_migrate.py \
  bin/pasarguard_bulk_migrate.py \
  bin/pasarguard_gateway_build.py \
  bin/pasarguard_gateway_verify.py \
  bin/pasarguard_manager.py; do
  if [[ ! -f "${repo_dir}/${required}" ]]; then
    echo "Release is incomplete; missing ${required}" >&2
    exit 1
  fi
done

install_file() {
  if [[ ${EUID} -eq 0 ]]; then
    install -o root -g root "$@"
  else
    install "$@"
  fi
}

install_file -d -m 0755 "${install_root}/bin" "${install_root}/docs" "${bin_dir}"
install_file -m 0755 "${repo_dir}"/bin/*.py "${install_root}/bin/"
install_file -m 0644 "${repo_dir}/VERSION" "${repo_dir}/LICENSE" "${repo_dir}/README.md" "${install_root}/"
if compgen -G "${repo_dir}/docs/*.md" >/dev/null; then
  install_file -m 0644 "${repo_dir}"/docs/*.md "${install_root}/docs/"
fi

for wrapper in "${repo_dir}"/wrappers/*; do
  install_file -m 0755 "${wrapper}" "${bin_dir}/$(basename "${wrapper}")"
done

python3 -m py_compile "${install_root}"/bin/*.py
version=$(tr -d '[:space:]' < "${install_root}/VERSION")
echo "PasarGuard Migration Kit ${version} installed successfully."
echo "Start with: pasarguard-bulk-migrate --help"
echo "Post-migration management: sudo pasarguard-manager"
