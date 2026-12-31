#!/bin/sh
# Copia a la consola los datos que publica scripts/update-data.py: la tabla de
# CVE de la NVD y el catálogo KEV. La consola los sirve desde su propio origen.
set -eu
cd "$(dirname "$0")/.."
mkdir -p public/data
cp ../data/cve/web-software.json public/data/web-software.json
cp ../data/kev/known_exploited_vulnerabilities.json public/data/kev.json
