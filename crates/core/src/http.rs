//! Cliente HTTPS de Centinela.
//!
//! No resuelve nombres: conecta a la IP que fijó [`crate::target::pin`] y usa el
//! nombre del origen solo para TLS (SNI y certificado) y para `Host`. Así un
//! cambio de DNS entre la validación y la conexión no lleva a una red interna.
//! No sigue redirecciones; cada petición pasa por el límite por host y gasta del
//! presupuesto de la revisión, y se identifica con [`USER_AGENT`].

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use thiserror::Error;

use crate::limits::{Budget, RateLimiter};
use crate::ownership::{Fetcher, Response as FetchResponse, VerifyError};
use crate::target::{Origin, Pinned};

/// Con este nombre ve el dueño del sitio a Centinela en sus registros.
pub const USER_AGENT: &str = concat!(
    "Centinela/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/lfposadac/centinela)"
);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Espera máxima por cada lectura o escritura.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Tiempo total de una petición, para que un servidor lento no la retenga.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Cuerpo máximo por defecto; las revisiones casi nunca necesitan el cuerpo.
pub const MAX_BODY_BYTES: usize = 512 * 1024;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("la ruta no es válida")]
    BadPath,
    #[error("se acabó el presupuesto de peticiones de esta revisión")]
    BudgetExhausted,
    #[error("no se pudo conectar: {0}")]
    Connect(String),
    #[error("falló TLS: {0}")]
    Tls(String),
    #[error("el certificado no es válido: {0}")]
    Certificate(CertProblem),
    #[error("la respuesta tardó demasiado")]
    Timeout,
    #[error("la respuesta no es HTTP válido")]
    Malformed,
    #[error("las cabeceras de la respuesta superan {MAX_HEADER_BYTES} bytes")]
    HeadersTooLarge,
}

/// Por qué no se aceptó el certificado del servidor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertProblem {
    Expired,
    NotYetValid,
    WrongName,
    UnknownIssuer,
    Other(String),
}

impl std::fmt::Display for CertProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired => write!(f, "venció"),
            Self::NotYetValid => write!(f, "todavía no es válido"),
            Self::WrongName => write!(f, "es de otro dominio"),
            Self::UnknownIssuer => write!(f, "no lo firma una autoridad reconocida"),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

/// Lo que se negoció en el saludo TLS.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub version: &'static str,
    pub cipher: String,
    /// Certificado del servidor (DER).
    pub leaf: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// El cuerpo superaba el límite y se cortó.
    pub truncated: bool,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Lo que necesitan las revisiones de un cliente HTTP. Las pruebas usan uno falso.
pub trait Http {
    fn get(&self, target: &Pinned, path: &str, max_body: usize) -> Result<Response, HttpError>;
}

pub struct Client {
    tls: Arc<ClientConfig>,
    limiter: Mutex<RateLimiter>,
    budget: Mutex<Budget>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Client {
    /// Cliente de una revisión, con las autoridades de certificación públicas.
    pub fn new(budget: Budget) -> Self {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(roots, budget, RateLimiter::default())
    }

    fn with_roots(roots: RootCertStore, budget: Budget, limiter: RateLimiter) -> Self {
        Self {
            tls: Arc::new(tls_config(roots)),
            limiter: Mutex::new(limiter),
            budget: Mutex::new(budget),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests(roots: RootCertStore, budget: Budget, limiter: RateLimiter) -> Self {
        Self::with_roots(roots, budget, limiter)
    }

    pub fn remaining(&self) -> u32 {
        lock(&self.budget).remaining()
    }
}

fn tls_config(roots: RootCertStore) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    match ClientConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions() {
        Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
        // Con el proveedor y las versiones por defecto esto no ocurre; si
        // ocurriera, un cliente sin raíces rechaza todo certificado.
        Err(_) => ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map(|b| b.with_root_certificates(RootCertStore::empty()).with_no_client_auth())
            .unwrap_or_else(|_| unreachable_config()),
    }
}

/// Último recurso sin `panic`: TLS 1.3 con el proveedor por defecto del proceso.
#[allow(deprecated)]
fn unreachable_config() -> ClientConfig {
    ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
}

/// Una ruta de origen (`/algo?x=1`) sin espacios ni caracteres de control, para
/// que nadie meta cabeceras en la petición.
fn valid_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && path.bytes().all(|b| b.is_ascii_graphic())
}

fn io_error(e: io::Error) -> HttpError {
    if let Some(tls) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return match tls {
            rustls::Error::InvalidCertificate(c) => HttpError::Certificate(match c {
                rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. } => {
                    CertProblem::Expired
                }
                rustls::CertificateError::NotValidYet | rustls::CertificateError::NotValidYetContext { .. } => {
                    CertProblem::NotYetValid
                }
                rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. } => {
                    CertProblem::WrongName
                }
                rustls::CertificateError::UnknownIssuer => CertProblem::UnknownIssuer,
                other => CertProblem::Other(format!("{other:?}")),
            }),
            other => HttpError::Tls(other.to_string()),
        };
    }
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => HttpError::Timeout,
        _ => HttpError::Connect(e.to_string()),
    }
}

impl Client {
    /// Hace solo el saludo TLS con el objetivo (sin petición HTTP). Gasta del
    /// presupuesto y respeta el límite por host, como cualquier petición.
    pub fn handshake(&self, target: &Pinned) -> Result<TlsInfo, HttpError> {
        let mut stream = self.connect(target)?;
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).map_err(io_error)?;
        }
        let version = match stream.conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
            _ => "otra",
        };
        let cipher = stream
            .conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_default();
        let leaf = stream
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.to_vec())
            .unwrap_or_default();
        stream.conn.send_close_notify();
        let _ = stream.conn.complete_io(&mut stream.sock);
        Ok(TlsInfo { version, cipher, leaf })
    }

    /// Conexión TLS a la IP fijada, dentro del presupuesto y el límite por host.
    fn connect(&self, target: &Pinned) -> Result<StreamOwned<ClientConnection, TcpStream>, HttpError> {
        if !lock(&self.budget).spend() {
            return Err(HttpError::BudgetExhausted);
        }
        let origin = target.origin();
        let wait = lock(&self.limiter).reserve(origin.host(), Instant::now());
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        let addr = SocketAddr::new(target.ip(), origin.port());
        let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(io_error)?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(io_error)?;
        tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(io_error)?;
        let name = ServerName::try_from(origin.host().to_owned()).map_err(|e| HttpError::Tls(e.to_string()))?;
        let conn = ClientConnection::new(Arc::clone(&self.tls), name).map_err(|e| HttpError::Tls(e.to_string()))?;
        Ok(StreamOwned::new(conn, tcp))
    }
}

impl Http for Client {
    fn get(&self, target: &Pinned, path: &str, max_body: usize) -> Result<Response, HttpError> {
        if !valid_path(path) {
            return Err(HttpError::BadPath);
        }
        let started = Instant::now();
        let mut stream = self.connect(target)?;
        let origin = target.origin();

        let host = if origin.port() == 443 {
            origin.host().to_owned()
        } else {
            format!("{}:{}", origin.host(), origin.port())
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).map_err(io_error)?;
        stream.flush().map_err(io_error)?;

        read_response(&mut stream, max_body, started)
    }
}

/// Lee una respuesta completa (la conexión se cierra al terminar) con límites de
/// tamaño y de tiempo.
fn read_response(stream: &mut impl Read, max_body: usize, started: Instant) -> Result<Response, HttpError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    // Margen para la codificación por partes, que agrega unos bytes por bloque.
    let cap = MAX_HEADER_BYTES + max_body + 64 * 1024;
    let mut header_end = None;
    loop {
        if started.elapsed() > TOTAL_TIMEOUT {
            return Err(HttpError::Timeout);
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            // Muchos servidores cierran sin avisar a TLS: es el fin de la respuesta.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(io_error(e)),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
            if header_end.is_none() && raw.len() > MAX_HEADER_BYTES {
                return Err(HttpError::HeadersTooLarge);
            }
        }
        if raw.len() > cap {
            break;
        }
    }
    let end = header_end.ok_or(HttpError::Malformed)?;
    let (status, headers) = parse_head(&raw[..end])?;
    let rest = &raw[end..];

    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    let mut body = if chunked {
        dechunk(rest).unwrap_or_else(|| rest.to_vec())
    } else {
        let length = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());
        match length {
            Some(len) => rest[..len.min(rest.len())].to_vec(),
            None => rest.to_vec(),
        }
    };
    let truncated = body.len() > max_body;
    body.truncate(max_body);
    Ok(Response {
        status,
        headers,
        body,
        truncated,
    })
}

type Head = (u16, Vec<(String, String)>);

fn parse_head(head: &[u8]) -> Result<Head, HttpError> {
    let mut slots = [httparse::EMPTY_HEADER; 128];
    let mut res = httparse::Response::new(&mut slots);
    match res.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(HttpError::Malformed),
    }
    let status = res.code.ok_or(HttpError::Malformed)?;
    let headers = res
        .headers
        .iter()
        .map(|h| (h.name.to_owned(), String::from_utf8_lossy(h.value).trim().to_owned()))
        .collect();
    Ok((status, headers))
}

/// Decodifica un cuerpo `Transfer-Encoding: chunked`. Si viene cortado, devuelve
/// lo que alcanzó a llegar.
fn dechunk(mut raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&raw[..line_end]).ok()?;
        let size_text = size_text.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        raw = &raw[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if raw.len() < size {
            out.extend_from_slice(raw);
            return Some(out);
        }
        out.extend_from_slice(&raw[..size]);
        raw = raw.get(size + 2..).unwrap_or(&[]);
        if raw.is_empty() {
            return Some(out);
        }
    }
}

/// Adapta el cliente a la verificación por `/.well-known`: solo acepta URLs del
/// origen fijado y conecta a su IP.
pub struct PinnedFetcher<'a, H: Http> {
    pub http: &'a H,
    pub target: &'a Pinned,
}

impl<H: Http> Fetcher for PinnedFetcher<'_, H> {
    fn get_without_redirects(&self, url: &str, max_bytes: usize) -> Result<FetchResponse, VerifyError> {
        let path = path_in(self.target.origin(), url).ok_or(VerifyError::FileUnavailable)?;
        let res = self
            .http
            .get(self.target, &path, max_bytes)
            .map_err(|_| VerifyError::FileUnavailable)?;
        if res.truncated {
            return Err(VerifyError::FileTooLarge);
        }
        Ok(FetchResponse {
            status: res.status,
            body: res.body,
        })
    }
}

/// La ruta (con consulta) de una URL, si pertenece al origen.
pub fn path_in(origin: &Origin, url: &str) -> Option<String> {
    if !origin.contains(url) {
        return None;
    }
    let parsed = url::Url::parse(url).ok()?;
    let mut path = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path.push('?');
        path.push_str(q);
    }
    valid_path(&path).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn paths_cannot_smuggle_headers_or_hosts() {
        assert!(valid_path("/"));
        assert!(valid_path("/a/b?x=1"));
        for bad in ["", "sin-barra", "//otro.example.com/", "/a b", "/a\r\nX-Evil: 1", "/ñ"] {
            assert!(!valid_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn fetcher_only_reaches_the_pinned_origin() {
        let origin = Origin::parse("example.com").unwrap();
        assert_eq!(
            path_in(&origin, "https://example.com/.well-known/centinela.txt?v=1").as_deref(),
            Some("/.well-known/centinela.txt?v=1")
        );
        for other in [
            "https://otro.example.com/",
            "http://example.com/",
            "https://example.com:8443/",
            "https://169.254.169.254/latest/meta-data/",
        ] {
            assert_eq!(path_in(&origin, other), None, "{other}");
        }
    }

    #[test]
    fn decodes_chunked_bodies() {
        assert_eq!(
            dechunk(b"4\r\nhola\r\n6\r\n mundo\r\n0\r\n\r\n").as_deref(),
            Some(&b"hola mundo"[..])
        );
        assert_eq!(dechunk(b"4;ext=1\r\nhola\r\n0\r\n\r\n").as_deref(), Some(&b"hola"[..]));
        // Cortado a la mitad: se queda con lo que llegó.
        assert_eq!(dechunk(b"a\r\nhola").as_deref(), Some(&b"hola"[..]));
        assert_eq!(dechunk(b"zz\r\n"), None);
    }

    #[test]
    fn reads_responses_within_limits() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: test\r\n\r\nhola!extra";
        let r = read_response(&mut &raw[..], 100, Instant::now()).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("server"), Some("test"));
        assert_eq!(r.body, b"hola!");
        let r = read_response(&mut &raw[..], 2, Instant::now()).unwrap();
        assert_eq!(r.body, b"ho");
        assert!(r.truncated);

        let huge = format!("HTTP/1.1 200 OK\r\nX: {}\r\n", "a".repeat(MAX_HEADER_BYTES + 10));
        assert!(matches!(
            read_response(&mut huge.as_bytes(), 10, Instant::now()),
            Err(HttpError::HeadersTooLarge)
        ));
        assert!(matches!(
            read_response(&mut &b"no es http\r\n\r\n"[..], 10, Instant::now()),
            Err(HttpError::Malformed)
        ));
    }

    /// Servidor HTTPS local de una sola respuesta. Devuelve el puerto, la raíz
    /// que firma su certificado y un canal con la petición que recibió.
    fn tls_server(host: &str, response: &'static [u8]) -> (u16, RootCertStore, mpsc::Receiver<String>) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let Ok((tcp, _)) = listener.accept() else { return };
            let Ok(conn) = ServerConnection::new(Arc::new(config)) else {
                return;
            };
            let mut s = StreamOwned::new(conn, tcp);
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            let _ = s.write_all(response);
            s.conn.send_close_notify();
            let _ = s.flush();
        });
        (port, roots, rx)
    }

    fn pinned(port: u16) -> Pinned {
        let origin = Origin::parse(&format!("https://sitio.example.com:{port}")).unwrap();
        Pinned::unchecked(origin, "127.0.0.1".parse().unwrap())
    }

    #[test]
    fn talks_https_to_the_pinned_ip_and_identifies_itself() {
        let (port, roots, rx) = tls_server(
            "sitio.example.com",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nStrict-Transport-Security: max-age=60\r\n\r\n4\r\nhola\r\n0\r\n\r\n",
        );
        let client = Client::for_tests(roots, Budget::new(5), RateLimiter::default());
        let res = client.get(&pinned(port), "/", 1024).unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.header("strict-transport-security"), Some("max-age=60"));
        assert_eq!(res.body, b"hola");
        let request = rx.recv().unwrap();
        assert!(request.starts_with("GET / HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: sitio.example.com:{port}\r\n")));
        assert!(request.contains(&format!("User-Agent: {USER_AGENT}\r\n")));
        assert_eq!(client.remaining(), 4);
    }

    #[test]
    fn refuses_a_certificate_for_another_name() {
        // El servidor presenta un certificado de otro dominio: TLS debe fallar.
        let (port, roots, _rx) = tls_server("otro.example.com", b"HTTP/1.1 200 OK\r\n\r\n");
        let client = Client::for_tests(roots, Budget::new(5), RateLimiter::default());
        assert!(matches!(
            client.get(&pinned(port), "/", 1024),
            Err(HttpError::Certificate(CertProblem::WrongName))
        ));
    }

    #[test]
    fn handshake_reports_version_and_certificate() {
        let (port, roots, _rx) = tls_server("sitio.example.com", b"");
        let client = Client::for_tests(roots, Budget::new(5), RateLimiter::default());
        let info = client.handshake(&pinned(port)).unwrap();
        assert_eq!(info.version, "TLS 1.3");
        assert!(!info.leaf.is_empty());
        assert_eq!(client.remaining(), 4, "el saludo gasta del presupuesto");
    }

    #[test]
    fn stops_when_the_budget_runs_out_and_rejects_bad_paths() {
        let client = Client::for_tests(RootCertStore::empty(), Budget::new(0), RateLimiter::default());
        assert!(matches!(
            client.get(&pinned(1), "/", 10),
            Err(HttpError::BudgetExhausted)
        ));
        assert!(matches!(
            client.get(&pinned(1), "/a\r\nX: 1", 10),
            Err(HttpError::BadPath)
        ));
    }
}
