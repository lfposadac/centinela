//! Archivos que no deberían estar publicados (`.git`, `.env`, respaldos…).
//!
//! Pide una lista corta y fija de rutas, dentro del presupuesto de la revisión.
//! Un 200 no basta: muchos sitios responden 200 a cualquier ruta, así que cada
//! archivo se reconoce por su contenido. De un archivo con secretos se guarda
//! dónde está y su tipo, nunca el valor (AGENTS.md, regla 4).

use crate::findings::{Finding, Severity};
use crate::http::{Http, HttpError, Response};
use crate::target::Pinned;

/// Lo que se lee de cada archivo: basta para reconocerlo.
const PROBE_BYTES: usize = 4096;

struct Probe {
    path: &'static str,
    id: &'static str,
    severity: Severity,
    title: &'static str,
    fix: &'static str,
    matches: fn(&[u8]) -> bool,
    /// Qué se encontró, sin copiar el contenido.
    describe: fn(&[u8]) -> String,
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

fn is_html(body: &[u8]) -> bool {
    let t = text(body).trim_start().to_ascii_lowercase();
    t.starts_with("<!doctype") || t.starts_with("<html")
}

/// Nombres de las variables de un `.env` (nunca sus valores).
fn env_keys(body: &[u8]) -> Vec<String> {
    text(body)
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let (k, _) = l.split_once('=')?;
            let k = k.trim().trim_start_matches("export ").trim();
            (!l.starts_with('#')
                && !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .then(|| k.to_owned())
        })
        .collect()
}

const SECRET_HINTS: [&str; 8] = [
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASS",
    "PRIVATE",
    "DATABASE_URL",
    "DSN",
];

const PROBES: [Probe; 7] = [
    Probe {
        path: "/.git/HEAD",
        id: "exposed.git",
        severity: Severity::High,
        title: "El repositorio .git está publicado",
        fix: "Bloquea /.git en el servidor web y no despliegues la carpeta .git; con ella se puede descargar todo el código y su historia.",
        matches: |b| text(b).starts_with("ref: refs/") || (b.len() >= 40 && b[..40].iter().all(u8::is_ascii_hexdigit)),
        describe: |_| "/.git/HEAD responde con una referencia de git".to_owned(),
    },
    Probe {
        path: "/.env",
        id: "exposed.env",
        severity: Severity::Critical,
        title: "El archivo .env está publicado",
        fix: "Saca el .env de la carpeta pública, bloquea los archivos que empiezan por punto y cambia todas las credenciales que tenía.",
        matches: |b| !is_html(b) && env_keys(b).len() >= 2,
        describe: |b| {
            let keys = env_keys(b);
            let secrets = keys
                .iter()
                .filter(|k| SECRET_HINTS.iter().any(|h| k.contains(h)))
                .count();
            format!("/.env con {} variables, {secrets} con nombre de credencial", keys.len())
        },
    },
    Probe {
        path: "/.DS_Store",
        id: "exposed.ds_store",
        severity: Severity::Low,
        title: "Un archivo .DS_Store revela los nombres de los archivos",
        fix: "Borra los .DS_Store del sitio publicado y agrégalos a .gitignore.",
        matches: |b| b.len() >= 8 && &b[4..8] == b"Bud1",
        describe: |_| "/.DS_Store con la lista de archivos de la carpeta".to_owned(),
    },
    Probe {
        path: "/.svn/entries",
        id: "exposed.svn",
        severity: Severity::High,
        title: "El repositorio .svn está publicado",
        fix: "Bloquea /.svn en el servidor web y no despliegues la carpeta del repositorio.",
        matches: |b| {
            !is_html(b) && (text(b).starts_with("10\n") || text(b).starts_with("12\n") || text(b).contains("dir\n"))
        },
        describe: |_| "/.svn/entries responde con datos del repositorio".to_owned(),
    },
    Probe {
        path: "/server-status",
        id: "exposed.server_status",
        severity: Severity::Medium,
        title: "La página de estado de Apache es pública",
        fix: "Restringe /server-status a la red interna (Require local) o desactiva mod_status.",
        matches: |b| text(b).contains("Apache Server Status"),
        describe: |_| "/server-status muestra las peticiones en curso y sus direcciones".to_owned(),
    },
    Probe {
        path: "/phpinfo.php",
        id: "exposed.phpinfo",
        severity: Severity::Medium,
        title: "phpinfo() está publicado",
        fix: "Borra phpinfo.php: muestra la configuración completa de PHP y del servidor.",
        matches: |b| text(b).contains("phpinfo()") || text(b).contains("PHP Version"),
        describe: |_| "/phpinfo.php muestra la configuración de PHP".to_owned(),
    },
    Probe {
        path: "/backup.zip",
        id: "exposed.backup",
        severity: Severity::High,
        title: "Hay un respaldo descargable",
        fix: "Saca los respaldos de la carpeta pública; guárdalos fuera del servidor web y cifrados.",
        matches: |b| b.starts_with(b"PK\x03\x04"),
        describe: |_| "/backup.zip es un archivo ZIP descargable".to_owned(),
    },
];

/// Rutas que pide la revisión, en orden. Sirve para saber cuánto presupuesto gasta.
pub fn paths() -> Vec<&'static str> {
    PROBES.iter().map(|p| p.path).collect()
}

fn finding(p: &Probe, res: &Response) -> Finding {
    Finding {
        id: p.id,
        severity: p.severity,
        title: p.title.to_owned(),
        evidence: (p.describe)(&res.body),
        observed: Vec::new(),
        fix: p.fix,
    }
}

/// Revisa las rutas conocidas. Se usa dentro de una revisión ya autorizada
/// (ver `scan::scan_exposed`): aquí no se verifica la propiedad.
pub(crate) fn check(target: &Pinned, http: &impl Http) -> Result<Vec<Finding>, HttpError> {
    let mut out = Vec::new();
    for p in &PROBES {
        let res = match http.get(target, p.path, PROBE_BYTES) {
            Ok(r) => r,
            Err(HttpError::BudgetExhausted) => break,
            Err(e) => return Err(e),
        };
        if res.status == 200 && (p.matches)(&res.body) {
            out.push(finding(p, &res));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Origin;
    use std::collections::HashMap;

    struct Site(HashMap<&'static str, (u16, Vec<u8>)>, u16, Vec<u8>);

    impl Http for Site {
        fn get(&self, _: &Pinned, path: &str, max: usize) -> Result<Response, HttpError> {
            let (status, body) = self.0.get(path).cloned().unwrap_or((self.1, self.2.clone()));
            Ok(Response {
                status,
                headers: vec![],
                truncated: body.len() > max,
                body: body.into_iter().take(max).collect(),
            })
        }
    }

    fn pinned() -> Pinned {
        Pinned::unchecked(
            Origin::parse("sitio.example.com").unwrap(),
            "93.184.216.34".parse().unwrap(),
        )
    }

    #[test]
    fn finds_exposed_files_by_their_content() {
        let site = Site(
            HashMap::from([
                ("/.git/HEAD", (200, b"ref: refs/heads/main\n".to_vec())),
                (
                    "/.env",
                    (
                        200,
                        b"APP_ENV=prod\nDB_PASSWORD=s3cr3t-valor\nSTRIPE_SECRET_KEY=sk_live_x\n".to_vec(),
                    ),
                ),
                ("/backup.zip", (200, b"PK\x03\x04resto".to_vec())),
            ]),
            404,
            b"no encontrado".to_vec(),
        );
        let found = check(&pinned(), &site).unwrap();
        let ids: Vec<_> = found.iter().map(|f| f.id).collect();
        assert_eq!(ids, ["exposed.git", "exposed.env", "exposed.backup"]);
        let env = &found[1];
        assert_eq!(env.evidence, "/.env con 3 variables, 2 con nombre de credencial");
        // Nunca el valor de un secreto.
        assert!(
            found
                .iter()
                .all(|f| !f.evidence.contains("s3cr3t") && !f.evidence.contains("sk_live"))
        );
    }

    #[test]
    fn a_site_that_answers_200_to_everything_is_not_a_finding() {
        let catch_all = Site(
            HashMap::new(),
            200,
            b"<!DOCTYPE html><html><body>Inicio</body></html>".to_vec(),
        );
        assert!(check(&pinned(), &catch_all).unwrap().is_empty());
    }
}
