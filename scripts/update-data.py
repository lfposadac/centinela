#!/usr/bin/env python3
"""Actualiza los datos públicos de los que depende Centinela.

- data/kev/known_exploited_vulnerabilities.json: el catálogo KEV de CISA,
  tal como lo publica CISA.
- data/cve/web-software.json: para el software que un servidor anuncia en sus
  cabeceras (Apache, nginx, PHP, OpenSSL, lighttpd), los CVE de la NVD con los
  rangos de versiones afectadas.

Solo usa la biblioteca estándar. Lo corre a diario .github/workflows/data.yml;
las pruebas del núcleo (crates/core/src/vulns.rs) validan los archivos.
Uso: python3 scripts/update-data.py [--only kev|cve]
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "Centinela/0.1 (+https://github.com/lfposadac/centinela)"

# Nombre que da software.rs (el de la cabecera, en minúsculas) → CPE de la NVD.
PRODUCTS = {
    "apache": "cpe:2.3:a:apache:http_server",
    "nginx": "cpe:2.3:a:f5:nginx",
    "php": "cpe:2.3:a:php:php",
    "openssl": "cpe:2.3:a:openssl:openssl",
    "lighttpd": "cpe:2.3:a:lighttpd:lighttpd",
}
# La NVD registró nginx con dos proveedores a lo largo del tiempo.
ALIASES = {"nginx": ["cpe:2.3:a:nginx:nginx"]}


def get(url, tries=5):
    headers = {"User-Agent": USER_AGENT}
    if url.startswith(NVD_URL) and os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429, 500, 502, 503, 504) or attempt == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == tries - 1:
                raise
        time.sleep(10 * (attempt + 1))
    raise RuntimeError("inalcanzable")


def update_kev():
    raw = get(KEV_URL)
    data = json.loads(raw)
    vulns = data.get("vulnerabilities")
    if not data.get("catalogVersion") or not isinstance(vulns, list) or len(vulns) < 1000:
        sys.exit("el catálogo KEV no tiene la forma esperada; no se reemplaza")
    if not all(isinstance(v, dict) and str(v.get("cveID", "")).startswith("CVE-") for v in vulns):
        sys.exit("el catálogo KEV trae entradas sin CVE; no se reemplaza")
    out = ROOT / "data/kev/known_exploited_vulnerabilities.json"
    old = json.loads(out.read_text()) if out.exists() else {}
    if old.get("catalogVersion") == data["catalogVersion"]:
        print(f"KEV {data['catalogVersion']}: sin cambios")
        return
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
    print(f"KEV {old.get('catalogVersion', '-')} → {data['catalogVersion']} ({len(vulns)} vulnerabilidades)")


def cvss(metrics):
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        rows = sorted(rows, key=lambda m: m.get("type") != "Primary")
        if rows:
            return float(rows[0]["cvssData"]["baseScore"])
    return None


def ranges_for(cve, prefixes):
    """Rangos de versiones vulnerables del producto en las configuraciones de la NVD."""
    out = []
    for conf in cve.get("configurations", []):
        # Una configuración «AND» con un sistema operativo dice que la falla solo
        # aplica sobre ese sistema (p. ej. PHP-CGI en Windows).
        platforms = []
        if conf.get("operator") == "AND":
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    parts = m["criteria"].split(":")
                    if parts[2] == "o" and not m.get("vulnerable"):
                        name = f"{parts[3]}:{parts[4]}"
                        if name not in platforms:
                            platforms.append(name)
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                crit = m["criteria"]
                if not any(crit.startswith(p + ":") for p in prefixes):
                    continue
                parts = crit.split(":")
                version, update = parts[5], parts[6]
                r = {}
                for key in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
                    if m.get(key):
                        r[{"versionStartIncluding": "start_including", "versionStartExcluding": "start_excluding",
                           "versionEndIncluding": "end_including", "versionEndExcluding": "end_excluding"}[key]] = m[key]
                if version not in ("*", "-"):
                    if update not in ("*", "-"):
                        continue  # versiones previas (alpha, rc): no se anuncian en producción
                    r = {"version": version}
                if not r:
                    continue  # «todas las versiones»: demasiado amplio para afirmarlo
                if platforms:
                    r["on"] = platforms
                if r not in out:
                    out.append(r)
    return out


def update_cve():
    rows = []
    for product, cpe in PRODUCTS.items():
        prefixes = [cpe] + ALIASES.get(product, [])
        seen = {}
        for prefix in prefixes:
            start = 0
            while True:
                q = urllib.parse.urlencode({"virtualMatchString": prefix, "resultsPerPage": 2000, "startIndex": start})
                page = json.loads(get(f"{NVD_URL}?{q}"))
                for item in page.get("vulnerabilities", []):
                    cve = item["cve"]
                    if cve.get("vulnStatus") == "Rejected":
                        continue
                    ranges = ranges_for(cve, prefixes)
                    if ranges:
                        prev = seen.get(cve["id"])
                        if prev:
                            prev["ranges"] += [r for r in ranges if r not in prev["ranges"]]
                        else:
                            seen[cve["id"]] = {"cve": cve["id"], "product": product, "cvss": cvss(cve.get("metrics", {})),
                                               "published": cve["published"][:10], "ranges": ranges}
                start += page.get("resultsPerPage", 0)
                time.sleep(1 if os.environ.get("NVD_API_KEY") else 7)
                if start >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
                    break
        print(f"{product}: {len(seen)} CVE con versiones")
        if len(seen) < 10:
            sys.exit(f"la NVD devolvió muy pocos CVE para {product}; no se reemplaza la tabla")
        rows += sorted(seen.values(), key=lambda r: r["cve"])
    out = ROOT / "data/cve/web-software.json"
    table = {
        "source": "NVD (https://nvd.nist.gov), API CVE 2.0",
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "products": {p: [c] + ALIASES.get(p, []) for p, c in PRODUCTS.items()},
        "vulnerabilities": rows,
    }
    if out.exists():
        old = json.loads(out.read_text())
        if old.get("vulnerabilities") == rows and old.get("products") == table["products"]:
            print("tabla de CVE: sin cambios")
            return
    out.write_text(json.dumps(table, ensure_ascii=False, separators=(",", ":")).replace('},{"cve"', '},\n{"cve"') + "\n")
    print(f"tabla de CVE: {len(rows)} filas")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["kev", "cve"])
    a = ap.parse_args()
    if a.only in (None, "kev"):
        update_kev()
    if a.only in (None, "cve"):
        update_cve()
