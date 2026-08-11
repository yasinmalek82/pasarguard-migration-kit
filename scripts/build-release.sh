#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
version=$(tr -d '[:space:]' < "${repo_dir}/VERSION")
dist_dir=${repo_dir}/dist
package_name=pasarguard-migration-kit-${version}
archive=${dist_dir}/pasarguard-migration-kit.tar.gz
stage_dir=$(mktemp -d)
trap 'rm -rf "${stage_dir}"' EXIT

rm -rf "${dist_dir}"
mkdir -p "${dist_dir}"
mkdir -p "${stage_dir}/${package_name}"
COPYFILE_DISABLE=1 tar \
  --exclude='.git' \
  --exclude='dist' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  -cf - -C "${repo_dir}" . | tar -xf - -C "${stage_dir}/${package_name}"
COPYFILE_DISABLE=1 tar -czf "${archive}" -C "${stage_dir}" "${package_name}"
(
  cd "${dist_dir}"
  sha256sum "$(basename "${archive}")" > SHA256SUMS
)
echo "${archive}"
echo "${dist_dir}/SHA256SUMS"
