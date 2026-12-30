// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Absolute `http` and `https` URLs: parsed, compared and built, and nothing
//! else.
//!
//! **This file is shared word for word** by oidc-caep-risc-rust,
//! gnap-caep-risc-rust, saml2-sp-rust and wsfed-caep-rust: change all four
//! together, and check them with `md5sum src/http_url.rs`.
//!
//! It stands where the `url` crate stood. These libraries only ever read an
//! issuer, an endpoint, a redirect or callback URL and a query string, and
//! `url` brought IDNA and the Unicode tables with it for that. Wherever this
//! module accepts a URL it agrees with the WHATWG URL Standard (and with
//! `url::Url`) on the scheme, host, port, path, query and fragment, and on the
//! whole serialization; the differential test at the end of this file holds it
//! to that. Everywhere else it REFUSES rather than guesses:
//!
//! - Only `http://` and `https://` (in any case) followed by a host. A
//!   relative reference, another scheme, and `http:host` without the two
//!   slashes are refused.
//! - Userinfo (`user:pass@host`) is refused, and so is any control character,
//!   any whitespace and a backslash, anywhere in the URL: each one is a way for
//!   one parser to read a different host from the next.
//! - The scheme and the host are lower-cased. A port is digits only, at most
//!   65535; the scheme's default (`80` for http, `443` for https) is dropped,
//!   as the standard drops it, so `port()` is `None` for it and
//!   `port_or_default()` gives the number.
//! - A host is one of: a DNS name of ASCII letters, digits, `-`, `_` and `.`,
//!   with no empty label; an IPv4 address in exactly four dotted-decimal parts
//!   (a host whose last label is a number and that is not one, such as
//!   `127.1`, `0x7f.0.0.1` or `2130706433`, is refused rather than read as an
//!   address); or a bracketed IPv6 literal, serialized as the standard does
//!   (`[::1]`).
//! - **No IDNA: a host holding any non-ASCII character is refused.** An issuer
//!   or endpoint with an internationalised domain name must be given in its
//!   A-label (punycode) form, `https://xn--bcher-kva.example/`. This module
//!   does not check that an A-label decodes; a name that does not resolve
//!   fails at the dial.
//! - The path keeps every percent-encoded octet as given (`%2F` stays `%2F`).
//!   The dot segments `.` and `..` (and their `%2e` spellings) are removed, and
//!   the characters the standard percent-encodes in a path (`"`, `<`, `>`,
//!   `^`, `` ` ``, `{`, `}` and every non-ASCII character, as UTF-8) are
//!   encoded, as `url` did; so are the query's (`"`, `<`, `>`, `'`, non-ASCII)
//!   and the fragment's (`"`, `<`, `>`, `` ` ``, non-ASCII).
//! - Query parameters are encoded and decoded as
//!   `application/x-www-form-urlencoded`, byte for byte as `url`'s
//!   `form_urlencoded` does: `form_encode`, `form_decode`, `append_pair`.
//!
//! Comparing two URLs is comparing what `as_str()` gives, or the parts; a
//! caller that compared raw strings before still compares raw strings.

#![allow(dead_code)]

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Why a URL was refused. The message never repeats the URL, so a secret in
/// a query cannot reach a log through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlError(&'static str);

impl UrlError {
    pub fn message(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for UrlError {}

/// The host of an `HttpUrl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, lower-cased ASCII.
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Host {
    /// A host as it is written in a URL: a name, a dotted-decimal IPv4
    /// address, or an IPv6 literal in brackets.
    pub fn parse(text: &str) -> Result<Host, UrlError> {
        parse_host(text)
    }

    /// Whether this host is the machine itself: the name `localhost`, an
    /// address in 127.0.0.0/8, or `::1`. Nothing is resolved.
    pub fn is_loopback(&self) -> bool {
        match self {
            Host::Domain(name) => name == "localhost",
            Host::Ipv4(address) => address.is_loopback(),
            Host::Ipv6(address) => address.is_loopback(),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Domain(name) => f.write_str(name),
            Host::Ipv4(address) => write!(f, "{address}"),
            Host::Ipv6(address) => write!(f, "[{}]", ipv6_text(address)),
        }
    }
}

/// An absolute http or https URL with a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpUrl {
    https: bool,
    host: Host,
    host_text: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
    text: String,
}

impl HttpUrl {
    /// Parses an absolute http(s) URL, or says why it is refused.
    pub fn parse(raw: &str) -> Result<HttpUrl, UrlError> {
        refuse_unsafe(raw)?;
        let Some((scheme, rest)) = raw.split_once(':') else {
            return Err(UrlError("not an absolute http or https URL"));
        };
        let https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(UrlError("not an http or https URL"));
        };
        let Some(rest) = rest.strip_prefix("//") else {
            return Err(UrlError("an http or https URL needs // and a host after its scheme"));
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(UrlError("a URL with userinfo (user@host) is refused"));
        }
        let (host, port) = split_authority(authority, https)?;
        let (before_fragment, fragment) = match tail.split_once('#') {
            Some((head, fragment)) => (head, Some(fragment)),
            None => (tail, None),
        };
        let (path, query) = match before_fragment.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (before_fragment, None),
        };
        let mut url = HttpUrl {
            https,
            host_text: host.to_string(),
            host,
            port,
            path: normalize_path(path),
            query: query.map(|text| encode(text, in_query_set)),
            fragment: fragment.map(|text| encode(text, in_fragment_set)),
            text: String::new(),
        };
        url.rebuild();
        Ok(url)
    }

    /// Resolves a reference (a `Location` header, say) against this URL, as
    /// the standard does for the references this module can hold: an
    /// absolute http(s) URL, `//host/...`, `/path`, `?query`, `#fragment` or a
    /// relative path. A reference naming another scheme is refused.
    pub fn join(&self, reference: &str) -> Result<HttpUrl, UrlError> {
        refuse_unsafe(reference)?;
        if has_scheme(reference) {
            return HttpUrl::parse(reference);
        }
        let origin = self.origin();
        let query = self.query.as_deref().map(|q| format!("?{q}")).unwrap_or_default();
        let joined = if reference.starts_with("//") {
            format!("{}:{reference}", self.scheme())
        } else if reference.starts_with('/') {
            format!("{origin}{reference}")
        } else if reference.is_empty() {
            format!("{origin}{}{query}", self.path)
        } else if reference.starts_with('?') {
            format!("{origin}{}{reference}", self.path)
        } else if reference.starts_with('#') {
            format!("{origin}{}{query}{reference}", self.path)
        } else {
            let directory = &self.path[..self.path.rfind('/').map(|at| at + 1).unwrap_or(0)];
            format!("{origin}{directory}{reference}")
        };
        HttpUrl::parse(&joined)
    }

    /// The whole URL, serialized as the standard serializes it.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// `http` or `https`.
    pub fn scheme(&self) -> &'static str {
        if self.https {
            "https"
        } else {
            "http"
        }
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The host as it is written in the URL: an IPv6 address in brackets.
    pub fn host_str(&self) -> &str {
        &self.host_text
    }

    /// The port, or `None` when it is the scheme's default.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The port, the scheme's default included.
    pub fn port_or_default(&self) -> u16 {
        self.port.unwrap_or(if self.https { 443 } else { 80 })
    }

    /// The path, never empty: at least `/`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The path's segments, split at each `/` after the first, each as
    /// written (still percent-encoded).
    pub fn path_segments(&self) -> impl Iterator<Item = &str> {
        self.path.strip_prefix('/').unwrap_or(&self.path).split('/')
    }

    /// The query without its `?`; `Some("")` for a URL ending in `?`.
    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    /// The fragment without its `#`; `Some("")` for a URL ending in `#`.
    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    /// `scheme://host[:port]`, the port left out when it is the default.
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{port}", self.scheme(), self.host_text),
            None => format!("{}://{}", self.scheme(), self.host_text),
        }
    }

    /// The query's pairs, decoded as `application/x-www-form-urlencoded`.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        form_decode(self.query.as_deref().unwrap_or(""))
    }

    /// Adds `name=value` to the end of the query, each form-encoded.
    pub fn append_pair(&mut self, name: &str, value: &str) {
        let mut query = self.query.take().unwrap_or_default();
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(&form_encode(name));
        query.push('=');
        query.push_str(&form_encode(value));
        self.query = Some(query);
        self.rebuild();
    }

    /// Replaces the query; the characters the standard encodes in a query
    /// (and `#`) are percent-encoded, tabs and newlines dropped.
    pub fn set_query(&mut self, query: Option<&str>) {
        self.query = query.map(|text| encode(&strip_tabs_and_newlines(text), in_query_set));
        self.rebuild();
    }

    /// Replaces the fragment; the characters the standard encodes in a
    /// fragment are percent-encoded.
    pub fn set_fragment(&mut self, fragment: Option<&str>) {
        self.fragment = fragment.map(|text| encode(text, in_fragment_set));
        self.rebuild();
    }

    /// Replaces the path, as the standard's path setter does: a `/` in
    /// front if it has none, dot segments removed, `?` and `#` encoded.
    pub fn set_path(&mut self, path: &str) {
        let path = strip_tabs_and_newlines(path).replace('\\', "/");
        let path = if path.starts_with('/') { path } else { format!("/{path}") };
        self.path = normalize_path(&path);
        self.rebuild();
    }

    /// Sets the port; the scheme's default is dropped.
    pub fn set_port(&mut self, port: Option<u16>) -> Result<(), UrlError> {
        self.port = port.filter(|port| *port != if self.https { 443 } else { 80 });
        self.rebuild();
        Ok(())
    }

    /// Switches between `http` and `https`; a port that is the new scheme's
    /// default is dropped. Any other scheme is refused.
    pub fn set_scheme(&mut self, scheme: &str) -> Result<(), UrlError> {
        self.https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(UrlError("not an http or https scheme"));
        };
        let port = self.port;
        self.set_port(port)
    }

    /// Replaces the host (a name, an IPv4 address or a bracketed IPv6
    /// literal); anything `Host::parse` refuses leaves the URL as it was.
    pub fn set_host(&mut self, host: &str) -> Result<(), UrlError> {
        let host = parse_host(host)?;
        self.host_text = host.to_string();
        self.host = host;
        self.rebuild();
        Ok(())
    }

    fn rebuild(&mut self) {
        let mut text = self.origin();
        text.push_str(&self.path);
        if let Some(query) = &self.query {
            text.push('?');
            text.push_str(query);
        }
        if let Some(fragment) = &self.fragment {
            text.push('#');
            text.push_str(fragment);
        }
        self.text = text;
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::str::FromStr for HttpUrl {
    type Err = UrlError;

    fn from_str(raw: &str) -> Result<HttpUrl, UrlError> {
        HttpUrl::parse(raw)
    }
}

/// The scheme a URI is written with, lower-cased (RFC 3986 section 3.1),
/// whether or not this module would accept the rest; `None` when it has none.
pub fn scheme_of(raw: &str) -> Option<String> {
    let (scheme, _) = raw.split_once(':')?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
}

/// `raw` without its userinfo, when its authority has one: the URL a reader
/// would take the host of (the standard reads the userinfo up to the
/// authority's last `@`), so a refusal can name that host and never the
/// secret. `None` when there is no userinfo.
///
/// An authority is read only where one starts: right after a scheme at the
/// very start of `raw` (`https://u@h/`), or at the start of a network-path
/// reference (`//u@h/`). Any other relative reference has none, so
/// `/login?next=https://u@h` is not taken for one with userinfo. The
/// authority ends at the first `/`, `?`, `#` or `\` (the standard reads `\`
/// as `/` in an http(s) URL).
pub fn without_userinfo(raw: &str) -> Option<String> {
    let (prefix, rest) = match raw.strip_prefix("//") {
        Some(rest) => ("//", rest),
        None => {
            // scheme_of ends at the first `:`, so `scheme.len()` is its
            // index; the prefix is taken from what is left, so no slice
            // can run past the end or into a character.
            let scheme = scheme_of(raw)?;
            let rest = raw[scheme.len()..].strip_prefix("://")?;
            (&raw[..raw.len() - rest.len()], rest)
        }
    };
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let at = rest[..end].rfind('@')?;
    Some(format!("{prefix}{}", &rest[at + 1..]))
}

/// Whether `raw` is an absolute URI with no fragment, as RFC 8707 asks of a
/// resource indicator. An http(s) URI must be one `HttpUrl::parse` accepts;
/// one of another scheme (`urn:example:api`) must be printable ASCII with no
/// space, no `"<>\^`{|}`, and no brackets (an IPv6 literal is only read in
/// http(s)); and when it has an authority (`foo://...`), that authority must
/// be one the standard reads (`other_authority_is_valid`).
pub fn is_absolute_uri_without_fragment(raw: &str) -> bool {
    let Some(scheme) = scheme_of(raw) else { return false };
    if scheme == "http" || scheme == "https" {
        return HttpUrl::parse(raw).is_ok_and(|url| url.fragment().is_none());
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}#[]".contains(&b)) {
        return false;
    }
    let after_scheme = raw.split_once(':').map_or("", |(_, rest)| rest);
    match after_scheme.strip_prefix("//") {
        Some(rest) => other_authority_is_valid(&rest[..rest.find(['/', '?']).unwrap_or(rest.len())]),
        None => true,
    }
}

/// The authority of a URI of another scheme, read as the standard reads one
/// with an opaque host: userinfo up to the last `@`, then the host, then an
/// optional `:` and a port of digits, at most 65535 (an empty port is no
/// port). The host may be empty only when there is neither userinfo nor a
/// `:` (`file:///etc/hosts`), so `foo://a@`, `foo://:80`, `foo://h:abc` and
/// `foo://h:65536` are refused, as `url` refused them.
fn other_authority_is_valid(authority: &str) -> bool {
    let (userinfo, host_and_port) = match authority.rfind('@') {
        Some(at) => (true, &authority[at + 1..]),
        None => (false, authority),
    };
    let (host, port) = match host_and_port.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_and_port, None),
    };
    if host.is_empty() {
        return !userinfo && port.is_none();
    }
    match port {
        None | Some("") => true,
        Some(port) => parse_port(port).is_ok(),
    }
}

/// `application/x-www-form-urlencoded` of one name or value: ASCII letters,
/// digits and `*-._` as they are, a space as `+`, every other byte `%XX`.
pub fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'*' | b'-' | b'.' | b'_') {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            push_percent(&mut out, byte);
        }
    }
    out
}

/// `name=value&...` from pairs, each form-encoded.
pub fn form_serialize<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(pairs: I) -> String {
    let mut out = String::new();
    for (name, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&form_encode(name));
        out.push('=');
        out.push_str(&form_encode(value));
    }
    out
}

/// The pairs of an `application/x-www-form-urlencoded` string: split at
/// `&` (empty pieces skipped), then at the first `=`; `+` is a space, `%XX`
/// a byte (a `%` not followed by two hex digits stays as it is), and the
/// bytes are read as UTF-8 with U+FFFD for what is not.
pub fn form_decode(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            (form_decode_one(name), form_decode_one(value))
        })
        .collect()
}

fn form_decode_one(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'+' {
            out.push(b' ');
            at += 1;
        } else if let (b'%', Some(high), Some(low)) = (byte, bytes.get(at + 1).and_then(|b| hex(*b)), bytes.get(at + 2).and_then(|b| hex(*b))) {
            out.push(high * 16 + low);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn push_percent(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(DIGITS[(byte >> 4) as usize] as char);
    out.push(DIGITS[(byte & 15) as usize] as char);
}

/// Refuses a control character, any whitespace (Unicode's, not only ASCII's)
/// and a backslash: the standard's parser drops tabs and newlines, trims
/// spaces and reads `\` as `/`, so each would let one string name one URL
/// here and another to whatever reads it next.
fn refuse_unsafe(raw: &str) -> Result<(), UrlError> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(UrlError("a URL holding whitespace or a control character is refused"));
    }
    if raw.contains('\\') {
        return Err(UrlError("a URL holding a backslash is refused"));
    }
    Ok(())
}

fn has_scheme(reference: &str) -> bool {
    let end = reference.find(['/', '?', '#']).unwrap_or(reference.len());
    reference[..end].contains(':') && scheme_of(reference).is_some()
}

fn split_authority(authority: &str, https: bool) -> Result<(Host, Option<u16>), UrlError> {
    let (host_text, port_text) = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(UrlError("an IPv6 host is missing its ]"));
        };
        let (host, after) = authority.split_at(close + 1);
        if after.is_empty() {
            (host, None)
        } else if let Some(port) = after.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err(UrlError("an IPv6 host is followed by something other than a port"));
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host = parse_host(host_text)?;
    let port = match port_text {
        None => None,
        Some(text) => Some(parse_port(text)?),
    };
    let default = if https { 443 } else { 80 };
    Ok((host, port.filter(|port| *port != default)))
}

fn parse_port(text: &str) -> Result<u16, UrlError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError("a port must be digits"));
    }
    let mut value: u32 = 0;
    for byte in text.bytes() {
        value = value * 10 + u32::from(byte - b'0');
        if value > 65535 {
            return Err(UrlError("a port must be at most 65535"));
        }
    }
    Ok(value as u16)
}

fn parse_host(text: &str) -> Result<Host, UrlError> {
    if let Some(inner) = text.strip_prefix('[') {
        let Some(inner) = inner.strip_suffix(']') else {
            return Err(UrlError("an IPv6 host is missing its ]"));
        };
        if !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return Err(UrlError("an IPv6 host is not an IPv6 address"));
        }
        return inner.parse::<Ipv6Addr>().map(Host::Ipv6).map_err(|_| UrlError("an IPv6 host is not an IPv6 address"));
    }
    if text.is_empty() {
        return Err(UrlError("a URL must name a host"));
    }
    if !text.is_ascii() {
        return Err(UrlError("a host must be ASCII: give an internationalised name in its A-label (punycode) form"));
    }
    let name = text.to_ascii_lowercase();
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err(UrlError("a host may hold only letters, digits, -, _ and ."));
    }
    if ends_in_number(&name) {
        return strict_ipv4(&name).map(Host::Ipv4).ok_or(UrlError("a numeric host must be an IPv4 address in four dotted-decimal parts"));
    }
    if name.split('.').any(str::is_empty) {
        return Err(UrlError("a host name may not have an empty label"));
    }
    Ok(Host::Domain(name))
}

/// The standard's "ends in a number": the last label (one trailing empty
/// label set aside) is all digits, or `0x` and hex digits. Such a host is an
/// IPv4 address to the standard, in any of its shorthand forms.
fn ends_in_number(name: &str) -> bool {
    let mut labels: Vec<&str> = name.split('.').collect();
    if labels.last() == Some(&"") {
        if labels.len() == 1 {
            return false;
        }
        labels.pop();
    }
    let last = labels.last().copied().unwrap_or("");
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    last.strip_prefix("0x").is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Four decimal parts, each 0 to 255 with no leading zero (a leading zero
/// is octal to the standard).
fn strict_ipv4(name: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (slot, part) in octets.iter_mut().zip(&parts) {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    Some(Ipv4Addr::from(octets))
}

/// The standard's IPv6 serializer: lower-case hex, no leading zeros, the
/// first longest run of two or more zero pieces as `::`, and an embedded
/// IPv4 address written in hex like the rest.
fn ipv6_text(address: &Ipv6Addr) -> String {
    let pieces = address.segments();
    let mut compress: Option<usize> = None;
    let mut best = 1;
    let mut at = 0;
    while at < 8 {
        if pieces[at] == 0 {
            let start = at;
            while at < 8 && pieces[at] == 0 {
                at += 1;
            }
            if at - start > best {
                best = at - start;
                compress = Some(start);
            }
        } else {
            at += 1;
        }
    }
    let mut out = String::new();
    let mut skipping = false;
    for (index, piece) in pieces.iter().enumerate() {
        if skipping && *piece == 0 {
            continue;
        }
        skipping = false;
        if compress == Some(index) {
            out.push_str(if index == 0 { "::" } else { ":" });
            skipping = true;
            continue;
        }
        out.push_str(&format!("{piece:x}"));
        if index != 7 {
            out.push(':');
        }
    }
    out
}

fn is_single_dot(segment: &str) -> bool {
    segment == "." || segment.eq_ignore_ascii_case("%2e")
}

fn is_double_dot(segment: &str) -> bool {
    matches!(segment.to_ascii_lowercase().as_str(), ".." | ".%2e" | "%2e." | "%2e%2e")
}

/// The standard's path state for a special URL: `raw` is empty or starts
/// with `/`; the result starts with `/`.
fn normalize_path(raw: &str) -> String {
    let body = raw.strip_prefix('/').unwrap_or(raw);
    let pieces: Vec<&str> = body.split('/').collect();
    let last = pieces.len() - 1;
    let mut segments: Vec<String> = Vec::with_capacity(pieces.len());
    for (index, piece) in pieces.iter().enumerate() {
        let at_end = index == last;
        if is_double_dot(piece) {
            segments.pop();
            if at_end {
                segments.push(String::new());
            }
        } else if is_single_dot(piece) {
            if at_end {
                segments.push(String::new());
            }
        } else {
            segments.push(encode(piece, in_path_set));
        }
    }
    format!("/{}", segments.join("/"))
}

fn strip_tabs_and_newlines(text: &str) -> String {
    text.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect()
}

fn in_control_set(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

fn in_path_set(byte: u8) -> bool {
    in_control_set(byte) || b" \"#<>?^`{}".contains(&byte)
}

fn in_query_set(byte: u8) -> bool {
    in_control_set(byte) || b" \"#<>'".contains(&byte)
}

fn in_fragment_set(byte: u8) -> bool {
    in_control_set(byte) || b" \"<>`".contains(&byte)
}

/// Percent-encodes the ASCII bytes `set` names and every non-ASCII byte;
/// leaves the rest, a `%` included, as it is.
fn encode(text: &str, set: fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, c) in text.char_indices() {
        if c.is_ascii() && !set(c as u8) {
            out.push(c);
        } else {
            for byte in text[index..index + c.len_utf8()].bytes() {
                push_percent(&mut out, byte);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    //! The differential test: every input below goes through `HttpUrl` and
    //! `url::Url` (a dev-dependency only). Wherever `HttpUrl` accepts, the two
    //! must agree on the scheme, host, port, path, query, fragment and the
    //! whole serialization. What `HttpUrl` refuses and `url` accepts is
    //! listed in `REFUSED_HERE_ONLY`, each with the reason.
    use super::*;

    /// Inputs both accept; they must agree.
    const ACCEPTED: &[&str] = &[
        "http://example.com",
        "https://example.com/",
        "HTTPS://EXAMPLE.COM/A/B",
        "HtTp://Example.Com:8080/x?y#z",
        "https://example.com:443/",
        "http://example.com:80/",
        "https://example.com:80/",
        "http://example.com:443/",
        "https://example.com:0443/",
        "https://example.com:00000000000000080/",
        "https://example.com:65535/",
        "http://example.com:0/",
        "https://a.b-c.d_e.example/",
        "https://-lead.example/",
        "https://trail-.example/",
        "https://xn--bcher-kva.example/",
        "https://XN--BCHER-KVA.example/",
        "http://127.0.0.1/",
        "http://127.0.0.1:3000/cb",
        "http://0.0.0.0/",
        "http://255.255.255.255/",
        "http://1.2.3.4.example/",
        "http://[::1]/",
        "http://[::1]:8080/a",
        "http://[0:0:0:0:0:0:0:1]/",
        "http://[::FFFF:127.0.0.1]/",
        "http://[2001:DB8::1]:443/",
        "https://[2001:db8:0:0:1:0:0:1]/",
        "https://[2001:0db8:0000:0000:0000:0000:0000:0001]/",
        "https://[1:0:0:2:0:0:0:3]/",
        "https://[0:0:1:0:0:0:0:0]/",
        "https://[1:2:3:4:5:6:7:8]/",
        "https://[::]/",
        "https://[1::]/",
        "https://[::1.2.3.4]/",
        "https://example.com?",
        "https://example.com#",
        "https://example.com?#",
        "https://example.com/?a=b&c=d",
        "https://example.com/p?q=1#frag",
        "https://example.com/p#frag?not-query",
        "https://example.com/p?q#f#g",
        "https://example.com/p?q?r",
        "https://example.com/a%2Fb",
        "https://example.com/a%2fb%2E",
        "https://example.com/%7Euser/%zz/%",
        "https://example.com/%",
        "https://example.com/a/./b/../c",
        "https://example.com/a/b/..",
        "https://example.com/a/b/.",
        "https://example.com/..",
        "https://example.com/../../x",
        "https://example.com/a/%2e/b",
        "https://example.com/a/%2E%2e/b",
        "https://example.com/a/.%2e",
        "https://example.com/a/%2e.",
        "https://example.com/a/...",
        "https://example.com/a/.b/..c",
        "https://example.com//double//slash/",
        "https://example.com/\"<>^`{}|",
        "https://example.com/caf\u{e9}/\u{1F600}",
        "https://example.com/?q=\"<>'`{}^|",
        "https://example.com/?q=caf\u{e9}",
        "https://example.com/#\"<>`'{}",
        "https://example.com/#caf\u{e9}",
        "https://example.com/?q=%41%zz%",
        "https://example.com/p;params,x=1",
        "https://example.com/!$&'()*+,;=:@",
        "https://example.com/?!$&'()*+,;=:@/?",
        "https://example.com/a?b=c&d=e+f&g=%20",
        "https://example.com/realm/acme/gnap",
        "https://sts.example/realm/acme/.well-known/openid-configuration",
    ];

    /// Inputs `url` accepts and this module refuses, and why.
    const REFUSED_HERE_ONLY: &[(&str, &str)] = &[
        (" https://example.com/", "leading space: url trims it; a string with whitespace is refused"),
        ("https://example.com/ ", "trailing space: url trims it"),
        ("https://exa\tmple.com/", "tab: url drops it, so the host read here would differ from the host written"),
        ("https://example.com/\n", "newline: url drops it"),
        ("https://example.com/a b", "space in the path: url encodes it; a URL with a space is not one a server sent"),
        ("https://example.com/a\u{a0}b", "a no-break space: whitespace to Unicode, encoded by url"),
        ("https://example.com/a\u{85}b", "a C1 control character, encoded by url"),
        ("https://example.com\\evil.com/", "backslash: url reads it as /, other parsers do not"),
        ("https://example.com/a\\b", "backslash in the path"),
        ("https://user@example.com/", "userinfo"),
        ("https://user:pass@example.com/", "userinfo"),
        ("http://localhost:80@evil.example/", "userinfo, the classic loopback disguise"),
        ("https://@example.com/", "an empty userinfo"),
        ("https:example.com", "no //: url accepts it for a special scheme"),
        ("https:/example.com", "one slash"),
        ("https:///example.com", "three slashes"),
        ("https://example.com:/", "an empty port: url reads it as the default"),
        ("https://b\u{fc}cher.example/", "non-ASCII host: no IDNA here; give the A-label xn--bcher-kva"),
        ("https://\u{0441}\u{0430}\u{0439}\u{0442}.example/", "non-ASCII host (Cyrillic), the homograph case"),
        ("https://EXAMPLE\u{3002}com/", "ideographic full stop: IDNA maps it to ."),
        ("https://\u{FF45}xample.com/", "fullwidth letter: IDNA maps it to e"),
        ("https://example.com./", "a trailing dot: an empty label"),
        ("https://a..b.example/", "an empty label"),
        ("https://.example.com/", "a leading empty label"),
        ("https://exa%6Dple.com/", "a percent-encoded host: url decodes it"),
        ("https://ex!ample.com/", "a punctuation character url allows in a host"),
        ("https://ex$ample.com/", "a punctuation character url allows in a host"),
        ("https://ex~ample.com/", "a punctuation character url allows in a host"),
        ("https://ex=ample.com/", "a punctuation character url allows in a host"),
        ("http://127.1/", "IPv4 shorthand: url reads 127.0.0.1"),
        ("http://2130706433/", "IPv4 as one number: url reads 127.0.0.1"),
        ("http://0x7f.0.0.1/", "IPv4 in hex"),
        ("http://0x7f000001/", "IPv4 in hex, one number"),
        ("http://0177.0.0.1/", "IPv4 in octal: url reads 127.0.0.1"),
        ("http://127.0.0.01/", "a leading zero: octal to url"),
        ("http://127.0.0.1./", "a trailing dot after an address"),
        ("http://1.2.3.0x4/", "a hex part"),
        ("http://0x/", "a lone 0x: url reads it as the number 0, the address 0.0.0.0"),
        ("http://localhost./", "a trailing dot on localhost: an empty label, so no loopback check can be fooled by it"),
    ];

    /// Inputs both refuse.
    const REFUSED_BY_BOTH: &[&str] = &[
        "",
        "example.com",
        "/relative/path",
        "//example.com/",
        "https://",
        "https:///",
        "https://:443/",
        "https://example.com:65536/",
        "https://example.com:99999999999/",
        "https://example.com:-1/",
        "https://example.com:8a/",
        "https://[::1/",
        "https://[::1]x/",
        "https://[::1%eth0]/",
        "https://[1:2:3:4:5:6:7:8:9]/",
        "https://[12345::]/",
        "https://[::1.2.3]/",
        "http://256.0.0.1/",
        "http://1.2.3.4.5/",
        "http://example.123/",
        "https://exa mple.com/",
        "https://exa<mple.com/",
        "https://exa^mple.com/",
        "https://exa|mple.com/",
        "https://exa%zzmple.com/",
    ];

    /// Inputs of other schemes: `url` accepts them, `HttpUrl` is for http(s)
    /// only.
    const OTHER_SCHEMES: &[&str] = &[
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>",
        "urn:ietf:params:oauth:token-type:jwt",
        "mailto:a@example.com",
        "httpx://example.com/",
        "ws://example.com/",
    ];

    /// What `HttpUrl` accepts and `url` refuses: **any label that begins
    /// `xn--` and does not decode** (punycode that is not valid, or that
    /// decodes to something IDNA disallows), whatever else the label holds.
    /// This module does not decode A-labels (see the module comment); such a
    /// name cannot be registered, so it fails at the dial. These are
    /// examples; `generated_inputs_agree_wherever_accepted` generates `xn--`
    /// labels and holds that nothing else is accepted here alone.
    const ACCEPTED_HERE_ONLY: &[(&str, &str)] = &[
        ("https://xn--zz.example/", "an A-label that does not decode"),
        ("https://a.xn--zz/", "the last label, the same"),
        ("https://xn--a-.example/", "an A-label ending in a hyphen"),
    ];

    /// Whether `input`'s host has a label that begins `xn--`: the one kind of
    /// host this module accepts and `url` may refuse.
    fn has_a_label(input: &str) -> bool {
        HttpUrl::parse(input).is_ok_and(|url| match url.host() {
            Host::Domain(name) => name.split('.').any(|label| label.starts_with("xn--")),
            _ => false,
        })
    }

    /// What ureq 3 dials is `http::Uri` parsed from `as_str()`: wherever it
    /// reads one, it must read the same scheme, host and port. A
    /// serialization `http::Uri` refuses is never dialled (saml2-sp-rust's
    /// and wsfed-caep-rust's `dialled_uri` refuse it).
    fn agree_with_http_uri(ours: &HttpUrl) -> bool {
        let Ok(uri) = ours.as_str().parse::<http::Uri>() else { return false };
        let input = ours.as_str();
        assert_eq!(uri.scheme_str(), Some(ours.scheme()), "http::Uri scheme of {input:?}");
        assert_eq!(uri.host().map(str::to_ascii_lowercase).as_deref(), Some(ours.host_str()), "http::Uri host of {input:?}");
        assert_eq!(uri.port_u16().unwrap_or(if ours.scheme() == "https" { 443 } else { 80 }), ours.port_or_default(), "http::Uri port of {input:?}");
        true
    }

    fn agree(input: &str) {
        let ours = HttpUrl::parse(input).unwrap_or_else(|e| panic!("refused {input:?}: {e}"));
        let theirs = url::Url::parse(input).unwrap_or_else(|e| panic!("url refused {input:?}: {e}"));
        assert_eq!(ours.as_str(), theirs.as_str(), "serialization of {input:?}");
        assert_eq!(ours.scheme(), theirs.scheme(), "scheme of {input:?}");
        assert_eq!(Some(ours.host_str()), theirs.host_str(), "host of {input:?}");
        assert_eq!(ours.port(), theirs.port(), "port of {input:?}");
        assert_eq!(Some(ours.port_or_default()), theirs.port_or_known_default(), "known port of {input:?}");
        assert_eq!(ours.path(), theirs.path(), "path of {input:?}");
        assert_eq!(ours.query(), theirs.query(), "query of {input:?}");
        assert_eq!(ours.fragment(), theirs.fragment(), "fragment of {input:?}");
        assert_eq!(ours.origin(), theirs.origin().ascii_serialization(), "origin of {input:?}");
        let segments: Vec<&str> = ours.path_segments().collect();
        let their_segments: Vec<&str> = theirs.path_segments().map(|s| s.collect()).unwrap_or_default();
        assert_eq!(segments, their_segments, "segments of {input:?}");
        let pairs = ours.query_pairs();
        let their_pairs: Vec<(String, String)> = theirs.query_pairs().into_owned().collect();
        assert_eq!(pairs, their_pairs, "query pairs of {input:?}");
        match (ours.host(), theirs.host()) {
            (Host::Domain(a), Some(url::Host::Domain(b))) => assert_eq!(a, b),
            (Host::Ipv4(a), Some(url::Host::Ipv4(b))) => assert_eq!(a, &b),
            (Host::Ipv6(a), Some(url::Host::Ipv6(b))) => assert_eq!(a, &b),
            (a, b) => panic!("host kinds differ for {input:?}: {a:?} {b:?}"),
        }
        let again = HttpUrl::parse(ours.as_str()).unwrap();
        assert_eq!(again, ours, "a serialization reads back as itself: {input:?}");
        agree_with_http_uri(&ours);
    }

    /// Inputs in `ACCEPTED` whose serialization `http::Uri` refuses, and why;
    /// every other one it must read, and agree with.
    const HTTP_URI_REFUSES: &[(&str, &str)] = &[];

    #[test]
    fn accepted_inputs_agree_with_http_uri() {
        let mut refused = Vec::new();
        for input in ACCEPTED {
            if !agree_with_http_uri(&HttpUrl::parse(input).unwrap()) {
                refused.push(*input);
            }
        }
        let listed: Vec<&str> = HTTP_URI_REFUSES.iter().map(|(input, _)| *input).collect();
        assert_eq!(refused, listed, "the inputs http::Uri refuses");
    }

    #[test]
    fn accepted_inputs_agree_with_url() {
        for input in ACCEPTED {
            agree(input);
        }
    }

    #[test]
    fn inputs_refused_here_only_are_refused_here_and_accepted_by_url() {
        for (input, why) in REFUSED_HERE_ONLY {
            assert!(HttpUrl::parse(input).is_err(), "accepted {input:?} ({why})");
            assert!(url::Url::parse(input).is_ok(), "url refuses {input:?}: move it to REFUSED_BY_BOTH ({why})");
        }
    }

    #[test]
    fn inputs_refused_by_both_are_refused() {
        for input in REFUSED_BY_BOTH {
            assert!(HttpUrl::parse(input).is_err(), "accepted {input:?}");
            assert!(url::Url::parse(input).is_err(), "url accepts {input:?}: move it");
        }
    }

    #[test]
    fn other_schemes_are_refused() {
        for input in OTHER_SCHEMES {
            assert!(HttpUrl::parse(input).is_err(), "accepted {input:?}");
            assert!(url::Url::parse(input).is_ok(), "url refuses {input:?}");
        }
    }

    #[test]
    fn inputs_accepted_here_only_are_listed() {
        for (input, why) in ACCEPTED_HERE_ONLY {
            assert!(has_a_label(input), "not an xn-- label: {input:?} ({why})");
            assert!(HttpUrl::parse(input).is_ok(), "refused {input:?} ({why})");
            assert!(url::Url::parse(input).is_err(), "url accepts {input:?}: move it to ACCEPTED ({why})");
        }
    }

    /// A deterministic generator over the characters that matter, so the
    /// property is checked on inputs nobody listed: wherever `HttpUrl`
    /// accepts, `url` accepts and agrees, except where a label begins `xn--`
    /// (`ACCEPTED_HERE_ONLY`); `xn--` is in the alphabet so such labels are
    /// generated too.
    #[test]
    fn generated_inputs_agree_wherever_accepted() {
        const PIECES: &[&str] = &[
            "a", "B", "0", "1", "9", "-", "_", ".", "..", "%2e", "%2E", "%41", "%", "%zz", "/", "//", "?", "#", "&", "=", "+", ":", "@", "[", "]", "::1", "127", "255", "256", "0", "\"", "<", ">", "'", "`", "^", "{", "}", "|", "~", "!", "$", "*", ";", ",", "(", "\u{e9}", "\u{1F600}", " ", "\t", "\\", "%00", "xn--", "xn--zz", "xn--bcher-kva", "x", "0x",
        ];
        const PREFIXES: &[&str] = &["http://", "https://", "HTTP://", "http://[", "https://h", "http://127.0.0.1", "https://a.b:", "http://[::1]", "https://xn--", "http://a.xn--"];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut accepted = 0;
        let mut a_labels = 0;
        for _ in 0..20_000 {
            let mut input = PREFIXES[(next() % PREFIXES.len() as u64) as usize].to_string();
            for _ in 0..(next() % 10) {
                input.push_str(PIECES[(next() % PIECES.len() as u64) as usize]);
            }
            if HttpUrl::parse(&input).is_ok() {
                accepted += 1;
                if url::Url::parse(&input).is_ok() {
                    agree(&input);
                } else {
                    assert!(has_a_label(&input), "accepted here only, with no xn-- label: {input:?}");
                    a_labels += 1;
                }
            }
        }
        assert!(accepted > 1000, "the generator found only {accepted} accepted inputs");
        assert!(a_labels > 0, "the generator made no xn-- label that url refuses");
    }

    #[test]
    fn join_agrees_with_url() {
        let bases = ["https://example.com/a/b/c?q=1#f", "http://[::1]:8080/dir/", "https://example.com", "http://127.0.0.1:3000/x/y"];
        let references = [
            "https://other.example/p", "HTTP://Other.Example:80/p", "//other.example/p", "//other.example", "/root", "/root/../x", "?only=query", "#only-fragment", "", "sibling", "./sibling", "../up", "../../../../way-up", "child/", "a?b#c", "%2e%2e/x", ".", "..", "/%7E",
        ];
        for base in bases {
            let ours = HttpUrl::parse(base).unwrap();
            let theirs = url::Url::parse(base).unwrap();
            for reference in references {
                let joined = ours.join(reference).unwrap_or_else(|e| panic!("{base} + {reference:?}: {e}"));
                let their_joined = theirs.join(reference).unwrap();
                assert_eq!(joined.as_str(), their_joined.as_str(), "{base} + {reference:?}");
            }
            for reference in ["ftp://example.com/", "javascript:alert(1)", "mailto:a@b", "https://user@evil.example/", "/a b", "\\\\evil.example/", "https:relative"] {
                assert!(ours.join(reference).is_err(), "{base} + {reference:?} was followed");
            }
        }
    }

    #[test]
    fn setters_agree_with_url() {
        for base in ["https://example.com/a?b=c#d", "http://localhost:3000/cb", "http://[::1]/x", "https://example.com:8443/"] {
            for port in [None, Some(80), Some(443), Some(3000), Some(0), Some(65535)] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_port(port).unwrap();
                theirs.set_port(port).unwrap();
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} port {port:?}");
            }
            for scheme in ["http", "https", "HTTPS"] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_scheme(scheme).unwrap();
                theirs.set_scheme(scheme).unwrap();
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} scheme {scheme}");
            }
            for host in ["other.example", "OTHER.example", "10.0.0.1", "[::2]", "[2001:db8::0:1]"] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_host(host).unwrap();
                theirs.set_host(Some(host)).unwrap();
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} host {host}");
                assert_eq!(ours, HttpUrl::parse(theirs.as_str()).unwrap());
            }
            for host in ["", "::1", "a b", "b\u{fc}cher.example", "user@host", "host:80", "127.1"] {
                let mut ours = HttpUrl::parse(base).unwrap();
                assert!(ours.set_host(host).is_err(), "{base} host {host:?}");
                assert_eq!(ours, HttpUrl::parse(base).unwrap(), "a refused host leaves the URL as it was");
            }
            for query in [None, Some(""), Some("a=b&c=d"), Some("x=\"<>'"), Some("caf\u{e9}=1"), Some("sp ace"), Some("has#hash")] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_query(query);
                theirs.set_query(query);
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} query {query:?}");
            }
            for fragment in [None, Some(""), Some("frag"), Some("a\"<>`b"), Some("caf\u{e9}")] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_fragment(fragment);
                theirs.set_fragment(fragment);
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} fragment {fragment:?}");
            }
            for path in ["/", "", "x/y", "/a/../b", "/a?b", "/a#b", "/caf\u{e9}", "/%2F"] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.set_path(path);
                theirs.set_path(path);
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} path {path:?}");
            }
            for (name, value) in [("a", "b"), ("push token", "x+y/z=="), ("caf\u{e9}", "\u{1F600}"), ("", ""), ("&=", "?#")] {
                let mut ours = HttpUrl::parse(base).unwrap();
                let mut theirs = url::Url::parse(base).unwrap();
                ours.append_pair(name, value);
                theirs.query_pairs_mut().append_pair(name, value);
                assert_eq!(ours.as_str(), theirs.as_str(), "{base} append {name:?}={value:?}");
            }
        }
    }

    #[test]
    fn form_encoding_agrees_with_url() {
        let samples = ["", "plain", "a b", "a+b", "a&b=c", "%41", "*-._~!'()", "caf\u{e9}", "\u{1F600}", "\0\u{7f}", "/?#[]@"];
        for sample in samples {
            let theirs: String = url::form_urlencoded::byte_serialize(sample.as_bytes()).collect();
            assert_eq!(form_encode(sample), theirs, "{sample:?}");
        }
        let pairs = [("a", "b"), ("c d", "e&f"), ("caf\u{e9}", "")];
        let theirs = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish();
        assert_eq!(form_serialize(pairs), theirs);
        let bodies = ["", "a=b", "a=b&c=d", "&&a=b&&", "a", "a=", "=b", "a=b=c", "a+b=c+d", "%41%42=%43", "%zz=%4", "%=%%", "a=%", "a=%4", "caf%C3%A9=%FF", "a=b;c=d", "%E2%82=x"];
        for body in bodies {
            let theirs: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
            assert_eq!(form_decode(body), theirs, "{body:?}");
        }
    }

    #[test]
    fn hosts_are_classified() {
        assert!(Host::parse("localhost").unwrap().is_loopback());
        assert!(Host::parse("LOCALHOST").unwrap().is_loopback());
        assert!(Host::parse("127.200.0.9").unwrap().is_loopback());
        assert!(Host::parse("[::1]").unwrap().is_loopback());
        assert!(Host::parse("[0:0::1]").unwrap().is_loopback());
        assert!(!Host::parse("127.0.0.1.example.com").unwrap().is_loopback());
        assert!(!Host::parse("0.0.0.0").unwrap().is_loopback());
        assert!(!Host::parse("[::ffff:127.0.0.1]").unwrap().is_loopback());
        assert!(!Host::parse("localhost.example").unwrap().is_loopback());
        assert!(Host::parse("127.1").is_err());
        assert!(Host::parse("::1").is_err());
        assert!(Host::parse("").is_err());
    }

    #[test]
    fn userinfo_is_set_aside_where_url_sets_it_aside() {
        for input in ["http://user@example.com/", "https://a:b@example.com:8443/p?q", "http://localhost:80@evil.example/", "http://a@b@c.example/", "https://@example.com/", "http://u:p@[::1]:3000/"] {
            let bare = without_userinfo(input).unwrap_or_else(|| panic!("{input}"));
            let ours = HttpUrl::parse(&bare).unwrap();
            let theirs = url::Url::parse(input).unwrap();
            assert_eq!(Some(ours.host_str()), theirs.host_str(), "{input}");
            assert_eq!(ours.port(), theirs.port(), "{input}");
            assert_eq!(ours.path(), theirs.path(), "{input}");
            assert!(!bare.contains('@'), "{input}");
        }
        for input in ["https://example.com/a@b", "https://example.com/?a@b", "https://example.com/#a@b", "mailto:a@b", "/a@b", "/login?next=https://u@h.example/", "?next=https://u@h.example/", "#https://u@h.example/", "next/https://u@h", "a?b=c://u@h", "https://example.com\\u@evil.example/"] {
            assert_eq!(without_userinfo(input), None, "{input}");
        }
        // A scheme with too little after it is no authority, and no panic.
        for input in ["https:", "https:/", "x:", "a:b", "ab:/", "a:x\u{e9}", "a:\u{e9}", "a:/\u{e9}", "h:/\u{1F600}"] {
            assert_eq!(without_userinfo(input), None, "{input}");
        }
        // A network-path reference has an authority, and the same reading.
        assert_eq!(without_userinfo("//u:p@h.example:8443/p").as_deref(), Some("//h.example:8443/p"));
        // The scheme is kept as written; the authority ends at a backslash.
        assert_eq!(without_userinfo("HTTP://u@h.example/").as_deref(), Some("HTTP://h.example/"));
        assert_eq!(without_userinfo("https://u@h.example\\x@y/").as_deref(), Some("https://h.example\\x@y/"));
    }

    #[test]
    fn refusals_never_repeat_the_url() {
        let secret = "https://user:s3cret@example.com/?token=s3cret";
        let message = HttpUrl::parse(secret).unwrap_err().to_string();
        assert!(!message.contains("s3cret"), "{message}");
    }

    #[test]
    fn schemes_and_resource_indicators() {
        assert_eq!(scheme_of("HTTPS://x").as_deref(), Some("https"));
        assert_eq!(scheme_of("urn:a:b").as_deref(), Some("urn"));
        assert_eq!(scheme_of("http://b\u{fc}cher.example/").as_deref(), Some("http"));
        assert_eq!(scheme_of("/relative"), None);
        assert_eq!(scheme_of("1http://x"), None);
        assert_eq!(scheme_of(""), None);
        let good = ["https://api.example/", "https://api.example/v1?x=1", "urn:example:api", "urn:", "ftp://files.example/x", "custom+scheme.1-a:x/y?z"];
        for uri in good {
            assert!(is_absolute_uri_without_fragment(uri), "{uri}");
            let theirs = url::Url::parse(uri).unwrap();
            assert!(theirs.fragment().is_none(), "{uri}");
        }
        let bad = ["", "api", "/api", "https://api.example/#f", "urn:a#b", "https://", "urn:a b", "urn:caf\u{e9}", "https://b\u{fc}cher.example/", "ftp://[::1/", "urn:a<b>"];
        for uri in bad {
            assert!(!is_absolute_uri_without_fragment(uri), "{uri}");
        }
        // Another scheme with an authority: refused wherever url refuses it,
        // and accepted wherever url accepts it.
        let refused = ["foo://h:abc/", "foo://h:99999/", "foo://h:65536", "foo://a@", "foo://a@/x", "foo://:80/", "foo://:", "foo://u:p@:1/", "foo://h:8a", "foo://h:80:90/", "foo://h:-1/"];
        for uri in refused {
            assert!(!is_absolute_uri_without_fragment(uri), "{uri}");
            assert!(url::Url::parse(uri).is_err(), "url accepts {uri}");
        }
        let accepted = ["foo://h/", "foo://h:65535/x", "foo://h:/x", "foo://h:0", "foo://u@h/", "foo://u:p@h:1/", "foo:///x", "foo://", "foo://h?q", "foo://h:80?q", "file:///etc/hosts"];
        for uri in accepted {
            assert!(is_absolute_uri_without_fragment(uri), "{uri}");
            assert!(url::Url::parse(uri).is_ok(), "url refuses {uri}");
        }
    }
    /// Every function here takes any string without panicking: each slice
    /// lands on a character boundary and inside the string. Short strings
    /// over the characters that end or split something, every one with a
    /// multibyte character at each offset, and generated longer ones.
    #[test]
    fn no_function_panics_on_any_input() {
        const ALPHABET: &[&str] = &[":", "/", "@", "?", "#", "[", "]", "%", "\\", ".", "a", "0", "\u{e9}", "\u{1F600}", " ", "\u{0}"];
        let mut inputs: Vec<String> = vec![String::new()];
        for a in ALPHABET {
            inputs.push(a.to_string());
            for b in ALPHABET {
                inputs.push(format!("{a}{b}"));
                for c in ALPHABET {
                    inputs.push(format!("{a}{b}{c}"));
                }
            }
        }
        let bases = ["https:", "https:/", "https://", "https://h", "https://u@h:1/p?q#f", "http://[::1]:80/a%2", "a:b", "foo://a@:", "x=%4&y=%e9%", "//u@h"];
        for base in bases {
            let chars: Vec<char> = base.chars().collect();
            for at in 0..=chars.len() {
                for wide in ['\u{e9}', '\u{20AC}', '\u{1F600}'] {
                    let mut text: String = chars[..at].iter().collect();
                    text.push(wide);
                    text.extend(&chars[at..]);
                    inputs.push(text);
                }
            }
            inputs.push(base.to_string());
        }
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..5_000 {
            let mut text = String::new();
            for _ in 0..(next() % 14) {
                text.push_str(ALPHABET[(next() % ALPHABET.len() as u64) as usize]);
            }
            inputs.push(format!("https://{text}"));
            inputs.push(text);
        }
        let bases: Vec<HttpUrl> = ["https://example.com/a/b?q=1#f", "http://[::1]:8080/", "https://example.com"].iter().map(|raw| HttpUrl::parse(raw).unwrap()).collect();
        for input in &inputs {
            let input = input.as_str();
            let _ = scheme_of(input);
            let _ = without_userinfo(input);
            let _ = is_absolute_uri_without_fragment(input);
            let _ = form_encode(input);
            let _ = form_decode(input);
            let _ = form_serialize([(input, input)]);
            let _ = Host::parse(input);
            let _ = input.parse::<HttpUrl>();
            if let Ok(url) = HttpUrl::parse(input) {
                let _ = (url.path_segments().count(), url.query_pairs(), url.origin(), url.host_str(), url.port_or_default());
            }
            for base in &bases {
                let _ = base.join(input);
                let mut url = base.clone();
                let _ = url.set_host(input);
                let _ = url.set_scheme(input);
                url.set_path(input);
                url.set_query(Some(input));
                url.set_fragment(Some(input));
                url.append_pair(input, input);
                let _ = (url.as_str().len(), url.path_segments().count(), url.query_pairs());
            }
        }
    }
}
