//! Klien HTTP(S) sinkron nyata, port `http_client.cpp` asli.
//!
//! Perilaku mengikuti jalur Linux asli (OpenSSL): HTTP/1.1,
//! `Connection: close`, `User-Agent: samp-qris/0.1`,
//! `Accept: application/json`, timeout 15 detik (default
//! `timeout_seconds` asli), body dibaca sampai tutup koneksi dengan
//! cap raw 2 MiB, transfer-encoding chunked di-decode, dan redirect
//! TIDAK diikuti — status 3xx dikembalikan apa adanya ke pemanggil
//! (jalur Linux asli tidak mengikuti redirect; WinHTTP Windows yang
//! mengikuti secara default tidak ditiru di sini).
//!
//! TLS memakai rustls + webpki-roots, pola yang sama dengan
//! `run_http_request` di crates/samp-server.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use crate::types::Http;

/// Timeout connect + baca + tulis, sama dengan default asli (15 dtk).
const TIMEOUT: Duration = Duration::from_secs(15);
/// Cap raw response, sama dengan jalur Linux asli (`2u << 20`).
const MAX_RAW_BYTES: usize = 2 << 20;

/// Implementasi nyata [`Http`]. Tanpa state; aman dipakai bersama.
pub struct RealHttp;

struct Url {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

/// Parse `http://`/`https://` saja, seperti `ParseUrl` asli, ditambah
/// host IPv6 dalam kurung siku. Path default `/`, query dipertahankan.
fn parse_url(url: &str) -> Result<Url, String> {
    let (https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("bad url".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    // Userinfo tidak dipakai gateway mana pun; buang bila ada.
    let authority = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    let (host, port) = if let Some(rest6) = authority.strip_prefix('[') {
        let end = rest6.find(']').ok_or("bad url")?;
        let host = &rest6[..end];
        let port = match rest6[end + 1..].strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad url")?,
            None if rest6.len() == end + 1 => default_port,
            None => return Err("bad url".to_string()),
        };
        (host.to_string(), port)
    } else {
        match authority.rfind(':') {
            Some(i) => (
                authority[..i].to_string(),
                authority[i + 1..].parse::<u16>().map_err(|_| "bad url")?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err("bad url".to_string());
    }
    Ok(Url {
        https,
        host,
        port,
        path,
    })
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn connect(url: &Url) -> Result<Box<dyn ReadWrite>, String> {
    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("dns failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("dns failed".to_string());
    }
    let mut last_err = String::new();
    let mut tcp = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| format!("connect failed: {last_err}"))?;
    let _ = tcp.set_read_timeout(Some(TIMEOUT));
    let _ = tcp.set_write_timeout(Some(TIMEOUT));
    if !url.https {
        return Ok(Box::new(tcp));
    }
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
        .map_err(|_| "bad url".to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("tls handshake failed: {e}"))?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

/// Susun request persis bentuk asli; header pemanggil diteruskan,
/// kecuali Host/Content-Length/Connection yang selalu milik kita
/// (menghindari header ganda).
fn build_request(method: &str, url: &Url, headers: &[(String, String)], body: &str) -> String {
    let host_header = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let default_port = if url.https { 443 } else { 80 };
    let host_header = if url.port != default_port {
        format!("{host_header}:{}", url.port)
    } else {
        host_header
    };
    let mut req = format!("{method} {} HTTP/1.1\r\n", url.path);
    req += &format!("Host: {host_header}\r\n");
    req += "User-Agent: samp-qris/0.1\r\n";
    req += "Accept: application/json\r\n";
    req += "Connection: close\r\n";
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        req += &format!("{name}: {value}\r\n");
    }
    if !body.is_empty() || method == "POST" || method == "PATCH" {
        req += &format!("Content-Length: {}\r\n", body.len());
    }
    req += "\r\n";
    req += body;
    req
}

/// Decode body chunked (ukuran hex, ekstensi `;...` dan trailer
/// diabaikan). Berhenti di chunk 0 atau data tidak lengkap.
fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(eol) = find(&body[pos..], b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&body[pos..pos + eol]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = pos + eol + 2;
        let end = (start + size).min(body.len());
        out.extend_from_slice(&body[start..end]);
        pos = start + size + 2; // lewati CRLF sesudah chunk
    }
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse raw response: status line, header, lalu body menurut
/// chunked / content-length / sisa byte.
fn parse_response(raw: &[u8]) -> Result<(u16, String), String> {
    if raw.is_empty() {
        return Err("empty response".to_string());
    }
    let text_head_end = find(raw, b"\r\n\r\n");
    let head_bytes = match text_head_end {
        Some(i) => &raw[..i],
        None => raw,
    };
    let head = String::from_utf8_lossy(head_bytes);
    if !head.starts_with("HTTP/") {
        return Err("bad http response".to_string());
    }
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("bad http response")?;
    let body_bytes: &[u8] = match text_head_end {
        Some(i) => &raw[i + 4..],
        None => &[],
    };
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().ok();
            }
        }
    }
    let body = if chunked {
        decode_chunked(body_bytes)
    } else if let Some(n) = content_length {
        body_bytes[..n.min(body_bytes.len())].to_vec()
    } else {
        body_bytes.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

impl Http for RealHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<(u16, String), String> {
        let url = parse_url(url)?;
        let mut stream = connect(&url)?;
        let req = build_request(method, &url, headers, body);
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("send failed: {e}"))?;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > MAX_RAW_BYTES {
                        break;
                    }
                }
                // TLS close_notify yang hilang sering muncul sebagai
                // error sesudah body utuh; asli memperlakukannya sama
                // (loop recv berhenti, raw yang ada di-parse).
                Err(_) if !raw.is_empty() => break,
                Err(e) => return Err(format!("recv failed: {e}")),
            }
        }
        parse_response(&raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    /// Server sekali-pakai: terima satu koneksi, kirim `response`,
    /// kembalikan request mentah yang diterima lewat channel.
    fn one_shot_server(response: &'static str) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            // Baca sampai header lengkap + body sesuai content-length.
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw).into_owned();
                        if let Some(i) = text.find("\r\n\r\n") {
                            let head = &text[..i];
                            let want: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (n, v) = l.split_once(':')?;
                                    n.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            if text.len() - (i + 4) >= want {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
            let _ = sock.write_all(response.as_bytes());
        });
        (format!("http://{addr}"), rx)
    }

    #[test]
    fn content_length_response_and_request_shape() {
        let (base, rx) = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
        );
        let headers = vec![
            ("Authorization".to_string(), "Basic abc".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let (status, body) = RealHttp
            .request(
                "POST",
                &format!("{base}/v2/charge?x=1"),
                &headers,
                "{\"a\":1}",
            )
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{\"ok\":true}");
        let req = rx.recv().unwrap();
        assert!(req.starts_with("POST /v2/charge?x=1 HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("User-Agent: samp-qris/0.1\r\n"));
        assert!(req.contains("Authorization: Basic abc\r\n"));
        assert!(req.contains("Content-Length: 7\r\n"));
        assert!(req.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn chunked_response_decoded() {
        let (base, _rx) = one_shot_server(
            "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n",
        );
        let (status, body) = RealHttp.request("GET", &base, &[], "").unwrap();
        assert_eq!(status, 201);
        assert_eq!(body, "hello world");
    }

    #[test]
    fn redirect_not_followed() {
        let (base, _rx) = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\n\
             Content-Length: 0\r\n\r\n",
        );
        let (status, body) = RealHttp.request("GET", &base, &[], "").unwrap();
        assert_eq!(status, 302);
        assert_eq!(body, "");
    }

    #[test]
    fn no_content_length_reads_to_close() {
        let (base, _rx) = one_shot_server("HTTP/1.0 404 Not Found\r\n\r\nnope");
        let (status, body) = RealHttp
            .request("GET", &format!("{base}/x"), &[], "")
            .unwrap();
        assert_eq!((status, body.as_str()), (404, "nope"));
    }

    #[test]
    fn bad_url_and_connect_failure() {
        assert!(RealHttp
            .request("GET", "ftp://example.com/", &[], "")
            .is_err());
        assert!(RealHttp.request("GET", "http://", &[], "").is_err());
        assert!(RealHttp
            .request("GET", "http://127.0.0.1:1/", &[], "")
            .is_err());
    }

    #[test]
    fn https_to_plain_server_fails() {
        let (base, _rx) = one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let https = base.replacen("http://", "https://", 1);
        assert!(RealHttp.request("GET", &https, &[], "").is_err());
    }

    #[test]
    fn parse_url_variants() {
        let u = parse_url("https://api.midtrans.com/v2/charge").unwrap();
        assert!(u.https && u.host == "api.midtrans.com" && u.port == 443 && u.path == "/v2/charge");
        let u = parse_url("http://127.0.0.1:7780").unwrap();
        assert!(!u.https && u.port == 7780 && u.path == "/");
        let u = parse_url("http://[::1]:8080/a?b=c").unwrap();
        assert!(u.host == "::1" && u.port == 8080 && u.path == "/a?b=c");
        assert!(parse_url("https://host:99999/").is_err());
        assert!(parse_url("example.com").is_err());
    }
}
