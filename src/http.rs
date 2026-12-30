// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::error::OidcError;

pub const MAX_BODY: usize = 2_000_000;

pub struct Answer {
    pub status: u16,
    pub content_type: String,
    pub body: String,
    /// The `DPoP-Nonce` response header, or empty.
    pub dpop_nonce: String,
    /// The `WWW-Authenticate` response header, or empty.
    pub www_authenticate: String,
    /// The `Retry-After` response header in seconds (its date form is not read).
    pub retry_after_sec: Option<u64>,
}

/// Back-channel HTTP. Redirects are not followed. The process proxy environment is ignored.
/// A 4xx or 5xx is an answer like any other (`http_status_as_error(false)`).
pub fn send(raw_url: &str, method: &str, headers: &[(String, String)], body: Option<&str>, ca: Option<&str>, code: &str) -> Result<Answer, OidcError> {
    let parts = url::Url::parse(raw_url).map_err(|_| OidcError::new(code, format!("{raw_url} is not an http(s) URL")))?;
    if parts.scheme() != "http" && parts.scheme() != "https" || parts.host_str().is_none() {
        return Err(OidcError::new(code, format!("{raw_url} is not an http(s) URL")));
    }
    let agent = agent(ca, code)?;
    // The url crate's serialization (percent-encoded, IDNA host), which is
    // what ureq 2 dialled; http::Uri alone refuses a non-ASCII path or query.
    let mut builder = ureq::http::Request::builder().method(method).uri(parts.as_str());
    for (key, value) in headers {
        builder = builder.header(key.as_str(), value.as_str());
    }
    // A POST or PUT without a body still sends an empty one, as before.
    let text = match body {
        Some(text) => Some(text.to_string()),
        None if method.eq_ignore_ascii_case("POST") || method.eq_ignore_ascii_case("PUT") => Some(String::new()),
        None => None,
    };
    let result = match text {
        Some(text) => builder.body(text).map(|request| agent.run(request)),
        None => builder.body(()).map(|request| agent.run(request)),
    };
    let result = result.map_err(|err| OidcError::new(code, format!("{raw_url}: {err}")))?;
    let response = match result {
        Ok(response) => response,
        Err(ureq::Error::Timeout(_)) => return Err(OidcError::new(code, format!("{raw_url} did not answer within 15 s"))),
        Err(err) => {
            let text = err.to_string();
            if text.to_ascii_lowercase().contains("timed out") || text.to_ascii_lowercase().contains("timeout") {
                return Err(OidcError::new(code, format!("{raw_url} did not answer within 15 s")));
            }
            return Err(OidcError::new(code, format!("{raw_url}: {text}")));
        }
    };
    let status = response.status().as_u16();
    let header = |name: &str| response.headers().get(name).and_then(|value| value.to_str().ok()).unwrap_or("").to_string();
    let content_type = header("content-type");
    let dpop_nonce = header("dpop-nonce");
    let retry_after_sec = header("retry-after").trim().parse::<u64>().ok();
    let www_authenticate = response.headers().get_all("www-authenticate").iter().filter_map(|value| value.to_str().ok()).collect::<Vec<_>>().join(", ");
    let mut buf = Vec::new();
    let mut reader = response.into_body().into_reader().take(MAX_BODY as u64 + 1);
    reader.read_to_end(&mut buf).map_err(|err| OidcError::new(code, format!("{raw_url}: {err}")))?;
    if buf.len() > MAX_BODY {
        return Err(OidcError::new(code, format!("{raw_url} answered more than {MAX_BODY} bytes")));
    }
    let body = String::from_utf8_lossy(&buf).into_owned();
    Ok(Answer { status, content_type, body, dpop_nonce, www_authenticate, retry_after_sec })
}

/// The operating system's trusted certificates (rustls-native-certs: the
/// store native-tls read on every platform), loaded once per process.
fn platform_roots() -> Arc<Vec<ureq::tls::Certificate<'static>>> {
    static ROOTS: OnceLock<Arc<Vec<ureq::tls::Certificate<'static>>>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let found = rustls_native_certs::load_native_certs();
            for error in &found.errors {
                log::warn!("the operating system's trusted certificates could not all be read: {error}");
            }
            if found.certs.is_empty() {
                log::warn!("the operating system's trust store holds no certificate: only tlsCa is trusted");
            }
            Arc::new(found.certs.iter().map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned()).collect())
        })
        .clone()
}

/// The certificates of a configured `tlsCa`: every CERTIFICATE block, each
/// one a certificate rustls can take as a trust anchor.
fn configured_roots(pem: &str, code: &str) -> Result<Vec<ureq::tls::Certificate<'static>>, OidcError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let refused = || OidcError::new(code, "the configured tlsCa is not a PEM trust anchor");
    let mut out = Vec::new();
    for der in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let der = der.map_err(|_| refused())?;
        let mut check = rustls::RootCertStore::empty();
        check.add(der.clone()).map_err(|_| refused())?;
        out.push(ureq::tls::Certificate::from_der(der.as_ref()).to_owned());
    }
    if out.is_empty() {
        return Err(refused());
    }
    Ok(out)
}

/// TLS 1.2 or 1.3 on this crate's provider (`tlsprovider.rs`), trusting the
/// operating system's store, and with `tlsCa` its certificates as well.
fn agent(ca: Option<&str>, code: &str) -> Result<ureq::Agent, OidcError> {
    let mut roots = platform_roots().as_ref().clone();
    if let Some(pem) = ca.filter(|text| !text.is_empty()) {
        roots.extend(configured_roots(pem, code)?);
    }
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::tlsprovider::provider())
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
        .build();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .allow_non_standard_methods(true)
        .tls_config(tls)
        .build();
    Ok(config.into())
}

#[cfg(test)]
mod tests {
    use super::{send, MAX_BODY};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    /// One HTTP/1.1 exchange on 127.0.0.1: the request's head and body go
    /// to the channel, `answer` is written back as it is.
    fn once(answer: Vec<u8>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/x", listener.local_addr().unwrap().port());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let n = stream.read(&mut buffer).unwrap_or(0);
                seen.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&seen).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end].lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    if seen.len() >= end + 4 + length {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            tx.send(String::from_utf8_lossy(&seen).to_string()).unwrap();
            let _ = stream.write_all(&answer);
        });
        (url, rx)
    }

    #[test]
    fn a_4xx_is_an_answer_with_its_headers_and_body() {
        let (url, rx) = once(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nDPoP-Nonce: n-1\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\nWWW-Authenticate: Bearer\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec());
        let answer = send(&url, "GET", &[("Accept".into(), "application/json".into())], None, None, "test").unwrap();
        assert_eq!(answer.status, 401);
        assert_eq!(answer.content_type, "application/json");
        assert_eq!(answer.dpop_nonce, "n-1");
        assert_eq!(answer.www_authenticate, "DPoP error=\"use_dpop_nonce\", Bearer");
        assert_eq!(answer.body, "{}");
        assert!(rx.recv().unwrap().to_ascii_lowercase().contains("accept: application/json"));
    }

    #[test]
    fn a_redirect_is_answered_not_followed() {
        let (url, _rx) = once(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        assert_eq!(send(&url, "GET", &[], None, None, "test").unwrap().status, 302);
    }

    #[test]
    fn a_post_without_a_body_sends_an_empty_one_and_a_patch_sends_its_own() {
        let (url, rx) = once(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec());
        assert_eq!(send(&url, "POST", &[], None, None, "test").unwrap().status, 204);
        assert!(rx.recv().unwrap().to_ascii_lowercase().contains("content-length: 0"));
        let (url, rx) = once(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        assert_eq!(send(&url, "PATCH", &[], Some("{\"a\":1}"), None, "test").unwrap().status, 200);
        let seen = rx.recv().unwrap();
        assert!(seen.starts_with("PATCH /x HTTP/1.1\r\n"), "{seen}");
        assert!(seen.ends_with("{\"a\":1}"), "{seen}");
    }

    #[test]
    fn a_body_over_the_limit_is_refused() {
        let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_BODY + 1).into_bytes();
        answer.extend(std::iter::repeat_n(b'a', MAX_BODY + 1));
        let (url, _rx) = once(answer);
        let err = send(&url, "GET", &[], None, None, "test").err().unwrap();
        assert!(err.to_string().contains(&format!("more than {MAX_BODY} bytes")), "{err}");
    }

    #[test]
    fn a_tls_ca_that_is_not_a_certificate_is_refused() {
        for ca in ["not pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"] {
            let err = send("https://127.0.0.1:1/x", "GET", &[], None, Some(ca), "test").err().unwrap();
            assert!(err.to_string().contains("not a PEM trust anchor"), "{err}");
        }
    }

    #[test]
    fn a_server_that_never_answers_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}/x", listener.local_addr().unwrap().port());
        let hold = thread::spawn(move || {
            let accepted = listener.accept();
            thread::sleep(std::time::Duration::from_secs(17));
            drop(accepted);
        });
        let err = send(&url, "GET", &[], None, None, "test").err().unwrap();
        assert!(err.to_string().contains("did not answer within 15 s"), "{err}");
        drop(hold);
    }

    #[test]
    fn a_non_ascii_path_and_query_are_sent_percent_encoded() {
        let (url, rx) = once(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        let url = format!("{url}/caf\u{e9}?name=J\u{fc}rgen");
        assert_eq!(send(&url, "GET", &[], None, None, "test").unwrap().status, 200);
        let seen = rx.recv().unwrap();
        assert!(seen.starts_with("GET /x/caf%C3%A9?name=J%C3%BCrgen HTTP/1.1\r\n"), "{seen}");
    }

    #[test]
    fn the_proxy_environment_is_not_used() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let proxy_url = format!("http://127.0.0.1:{}", proxy.local_addr().unwrap().port());
        let (url, _rx) = once(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec());
        let names = ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
        let saved: Vec<Option<String>> = names.iter().map(|name| std::env::var(name).ok()).collect();
        for name in names {
            std::env::set_var(name, &proxy_url);
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
        let answer = send(&url, "GET", &[], None, None, "test");
        for (name, value) in names.iter().zip(saved) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert_eq!(answer.unwrap().status, 204, "answered by the server, not the proxy");
        assert!(proxy.accept().is_err(), "nothing connected to the proxy");
    }
}
