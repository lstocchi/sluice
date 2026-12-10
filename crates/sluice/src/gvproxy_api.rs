//! gvproxy's services REST API, over the sandbox's `gvproxy-services.sock`.
//!
//! The #687 outbound filter exposes a runtime allowlist at
//! `/services/filter/allowlist`. Sluice uses it for `sluice egress
//! add|rm|ls` and to verify at startup that the gvproxy build really has
//! the filter: a gvproxy without #687 answers 404, and silently running
//! without the filter would give the agent unrestricted egress.
//!
//! The wire format is plain HTTP/1.1 over `AF_UNIX`, so this module holds
//! a deliberately small client: no redirects, no keep-alive, one request
//! per connection.

use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::time::Duration;

use crate::supervisor::socket;

/// Where the #687 filter mounts its API.
const API_BASE: &str = "/services/filter";

/// A filter API reply is a small JSON document; anything larger is a
/// misbehaving server, not a policy listing.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// The supervisor answers RPCs on one thread, so an `egress` request must
/// not stall the event loop for long. A local gvproxy replies in
/// milliseconds; three seconds only bounds a wedged child.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

/// Runtime administration of one sandbox's filter.
///
/// A trait so the supervisor's tests can script allowlist replies without
/// a gvproxy on the machine, the same way the network launcher does.
pub trait EgressAdmin: Send + Sync {
    /// The current allowlist and whether it is enforced.
    fn allowlist(&self) -> Result<Allowlist>;
    /// Adds one domain; gvproxy includes its subdomains automatically.
    fn add(&self, domain: &str) -> Result<()>;
    /// Removes one dynamic entry. Config patterns cannot be removed.
    fn remove(&self, domain: &str) -> Result<()>;
}

impl<T: EgressAdmin + ?Sized> EgressAdmin for std::sync::Arc<T> {
    fn allowlist(&self) -> Result<Allowlist> {
        (**self).allowlist()
    }

    fn add(&self, domain: &str) -> Result<()> {
        (**self).add(domain)
    }

    fn remove(&self, domain: &str) -> Result<()> {
        (**self).remove(domain)
    }
}

/// The filter's view of the allowlist.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct Allowlist {
    /// Entries added at runtime, as plain domain names. gvproxy encodes
    /// an empty slice as `null`, so a missing or null field is empty.
    #[serde(default, deserialize_with = "null_as_default")]
    pub domains: Vec<AllowEntry>,
    /// The regex patterns from the generated config (`outboundAllow`).
    #[serde(default, deserialize_with = "null_as_default")]
    pub config_patterns: Vec<String>,
    /// Whether the filter is denying names not on either list.
    #[serde(default)]
    pub enforced: bool,
}

/// Reads a field that gvproxy may serialise as `null` (Go's encoding/json
/// writes a nil slice that way) as its default value.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl Allowlist {
    /// The runtime domains, in the order gvproxy reports them.
    pub fn domain_names(&self) -> impl Iterator<Item = &str> {
        self.domains.iter().map(|entry| entry.domain.as_str())
    }
}

/// One runtime allowlist entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct AllowEntry {
    pub domain: String,
}

/// The client for one sandbox's services socket.
#[derive(Clone, Debug)]
pub struct FilterApi {
    socket: PathBuf,
    timeout: Duration,
}

impl FilterApi {
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Shortens the per-request timeout; the startup probe wants to fail
    /// while the gvproxy launch window is still open.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn request(&self, method: &str, resource: &str, body: Option<&str>) -> Result<HttpResponse> {
        let mut stream = socket::connect(&self.socket, self.timeout).with_context(|| {
            format!(
                "cannot reach gvproxy's services socket at {}",
                self.socket.display()
            )
        })?;
        // `socket::connect` sets both timeouts too; repeating them here
        // keeps the "never block the supervisor forever" guarantee local
        // to the client that runs on the event loop.
        stream
            .set_read_timeout(Some(self.timeout))
            .context("cannot set the read timeout for gvproxy")?;
        stream
            .set_write_timeout(Some(self.timeout))
            .context("cannot set the write timeout for gvproxy")?;
        let path = format!("{API_BASE}{resource}");
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept: application/json\r\n"
        );
        if let Some(body) = body {
            head.push_str("Content-Type: application/json\r\n");
            let _ = write!(head, "Content-Length: {}\r\n", body.len());
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .context("cannot send the request to gvproxy")?;
        if let Some(body) = body {
            stream
                .write_all(body.as_bytes())
                .context("cannot send the request body to gvproxy")?;
        }
        stream.flush().context("cannot flush the gvproxy request")?;

        let limit = u64::try_from(MAX_RESPONSE_BYTES)
            .context("the response limit does not fit in u64")?
            .saturating_add(1);
        let mut raw = Vec::new();
        stream
            .take(limit)
            .read_to_end(&mut raw)
            .context("cannot read gvproxy's reply")?;
        if raw.len() > MAX_RESPONSE_BYTES {
            bail!("gvproxy's reply is larger than {MAX_RESPONSE_BYTES} bytes");
        }
        parse_response(&raw)
    }

    fn send<T: DeserializeOwned>(
        &self,
        method: &str,
        resource: &str,
        body: Option<&str>,
    ) -> Result<T> {
        let response = self.request(method, resource, body)?;
        if !(200..300).contains(&response.status) {
            let detail = response.body.trim();
            if response.status == 404 {
                bail!(
                    "gvproxy does not expose the #687 filter API (404 on {API_BASE}{resource}); \
                     install a #687 build or set SLUICE_GVPROXY: {detail}"
                );
            }
            bail!(
                "gvproxy answered {} for {API_BASE}{resource}: {detail}",
                response.status
            );
        }
        serde_json::from_str(&response.body).with_context(|| {
            format!(
                "cannot parse gvproxy's reply for {API_BASE}{resource}: {}",
                response.body.trim()
            )
        })
    }
}

impl EgressAdmin for FilterApi {
    fn allowlist(&self) -> Result<Allowlist> {
        self.send("GET", "/allowlist", None)
    }

    fn add(&self, domain: &str) -> Result<()> {
        let body = serde_json::json!({ "domain": domain }).to_string();
        let mutation: Mutation = self.send("POST", "/allowlist", Some(&body))?;
        check_mutation(mutation, "allow", domain)
    }

    fn remove(&self, domain: &str) -> Result<()> {
        let body = serde_json::json!({ "domain": domain }).to_string();
        let mutation: Mutation = self.send("DELETE", "/allowlist", Some(&body))?;
        check_mutation(mutation, "remove", domain)
    }
}

#[derive(Debug, Deserialize)]
struct Mutation {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

fn check_mutation(mutation: Mutation, action: &str, domain: &str) -> Result<()> {
    if mutation.success {
        if action == "remove" && !mutation.removed {
            bail!("gvproxy reported success but did not remove {domain}");
        }
        return Ok(());
    }
    let detail = mutation
        .error
        .or(mutation.note)
        .unwrap_or_else(|| "gvproxy refused the change".to_owned());
    bail!("cannot {action} {domain}: {detail}")
}

struct HttpResponse {
    status: u16,
    body: String,
}

fn parse_response(raw: &[u8]) -> Result<HttpResponse> {
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("gvproxy's reply has no header terminator")?;
    let head = std::str::from_utf8(&raw[..separator])
        .context("gvproxy's reply headers are not valid UTF-8")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("gvproxy's reply has no status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .with_context(|| format!("cannot parse gvproxy's status line: {status_line}"))?;

    let chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower
            .strip_prefix("transfer-encoding:")
            .is_some_and(|value| value.trim().contains("chunked"))
    });
    let body_bytes = &raw[separator + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok(HttpResponse {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// Decodes an HTTP/1.1 chunked body. Go's `net/http` switches to chunked
/// when a handler's reply outgrows its 2 KiB auto-buffering, which a long
/// allowlist can.
fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .context("a chunked reply ended before its size line")?;
        let size_line =
            std::str::from_utf8(&body[..line_end]).context("a chunk size is not valid UTF-8")?;
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .with_context(|| format!("cannot parse the chunk size {size_text:?}"))?;
        body = &body[line_end + 2..];
        if size == 0 {
            // The last chunk is followed by an optional trailer section
            // and a final empty line: either a bare `\r\n`, or trailer
            // lines whose terminator ends the reply. Bytes after that
            // terminator (a concatenated message, for instance) are
            // refused rather than silently treated as trailers.
            let bare = body == b"\r\n";
            let trailers = !body.starts_with(b"\r\n")
                && body
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .is_some_and(|at| at + 4 == body.len());
            if !bare && !trailers {
                bail!("a chunked reply has a malformed end");
            }
            return Ok(out);
        }
        let Some(chunk) = body.get(..size) else {
            bail!("a chunked reply is truncated");
        };
        out.extend_from_slice(chunk);
        let Some(terminator) = body.get(size..size + 2) else {
            bail!("a chunked reply has no chunk terminator");
        };
        if terminator != b"\r\n" {
            bail!("a chunked reply has an invalid chunk terminator");
        }
        body = &body[size + 2..];
    }
}

/// A scripted [`EgressAdmin`] for the supervisor tests.
#[cfg(test)]
#[derive(Default)]
pub struct FakeEgress {
    state: std::sync::Mutex<FakeEgressState>,
}

#[cfg(test)]
#[derive(Default)]
struct FakeEgressState {
    domains: Vec<String>,
    config_patterns: Vec<String>,
    enforced: bool,
    added: Vec<String>,
    removed: Vec<String>,
}

#[cfg(test)]
impl FakeEgress {
    /// A filter configured with an allowlist at boot: gvproxy reports it
    /// as enforcing before any runtime entry is added.
    #[must_use]
    pub fn enforcing(config_patterns: Vec<String>) -> Self {
        Self {
            state: std::sync::Mutex::new(FakeEgressState {
                config_patterns,
                enforced: true,
                ..FakeEgressState::default()
            }),
        }
    }

    #[must_use]
    pub fn added(&self) -> Vec<String> {
        self.state.lock().unwrap().added.clone()
    }

    #[must_use]
    pub fn removed(&self) -> Vec<String> {
        self.state.lock().unwrap().removed.clone()
    }
}

#[cfg(test)]
impl EgressAdmin for FakeEgress {
    fn allowlist(&self) -> Result<Allowlist> {
        let state = self.state.lock().unwrap();
        Ok(Allowlist {
            domains: state
                .domains
                .iter()
                .map(|domain| AllowEntry {
                    domain: domain.clone(),
                })
                .collect(),
            config_patterns: state.config_patterns.clone(),
            enforced: state.enforced,
        })
    }

    fn add(&self, domain: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.added.push(domain.to_owned());
        if !state.domains.iter().any(|entry| entry == domain) {
            state.domains.push(domain.to_owned());
        }
        Ok(())
    }

    fn remove(&self, domain: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.removed.push(domain.to_owned());
        state.domains.retain(|entry| entry != domain);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::socket;
    use std::net::Shutdown;
    use tempfile::TempDir;

    /// Serves one canned HTTP response on a unix socket and returns the
    /// request it received.
    fn serve_once(
        dir: &TempDir,
        response: &'static [u8],
    ) -> (FilterApi, std::thread::JoinHandle<String>) {
        let path = dir.path().join("services.sock");
        let listener = socket::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            // Read until the header block and, when present, the body.
            loop {
                let count = std::io::Read::read(&mut stream, &mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..index]);
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if request.len() >= index + 4 + length {
                        break;
                    }
                }
            }
            std::io::Write::write_all(&mut stream, response).unwrap();
            let _ = stream.shutdown(Shutdown::Both);
            String::from_utf8_lossy(&request).into_owned()
        });
        (
            FilterApi::new(&path).with_timeout(Duration::from_secs(2)),
            handle,
        )
    }

    fn response(status: &str, body: &str) -> &'static [u8] {
        // Leaked on purpose: the fake server thread outlives the
        // reference, and the test process is short.
        Box::leak(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        )
        .as_bytes()
    }

    #[test]
    fn allowlist_parses_and_reports_enforcement() {
        let dir = TempDir::new().unwrap();
        let (api, server) = serve_once(
            &dir,
            response(
                "200 OK",
                r#"{"domains":[{"domain":"api.anthropic.com","added_at":"2026-04-22T10:30:00Z"}],"config_patterns":["^api\\.anthropic\\.com$"],"enforced":true}"#,
            ),
        );
        let allowlist = api.allowlist().unwrap();
        assert!(allowlist.enforced);
        assert_eq!(
            allowlist.domain_names().collect::<Vec<_>>(),
            ["api.anthropic.com"]
        );
        assert_eq!(allowlist.config_patterns, [r"^api\.anthropic\.com$"]);
        let request = server.join().unwrap();
        assert!(
            request.starts_with("GET /services/filter/allowlist HTTP/1.1"),
            "{request}"
        );
    }

    #[test]
    fn null_runtime_and_config_lists_parse_as_empty() {
        // A filter with only config patterns serialises the empty runtime
        // slice as null; Go writes nil slices that way. This is the reply
        // of a fresh sandbox whose agent has an allowlist but no runtime
        // additions.
        let dir = TempDir::new().unwrap();
        let (api, server) = serve_once(
            &dir,
            response(
                "200 OK",
                r#"{"config_patterns":["^api\\.anthropic\\.com$"],"domains":null,"enforced":true}"#,
            ),
        );
        let allowlist = api.allowlist().unwrap();
        assert!(allowlist.enforced);
        assert_eq!(allowlist.domains, Vec::<AllowEntry>::new());
        assert_eq!(allowlist.config_patterns, [r"^api\.anthropic\.com$"]);
        server.join().unwrap();

        let dir = TempDir::new().unwrap();
        let (api, server) = serve_once(
            &dir,
            response(
                "200 OK",
                r#"{"config_patterns":null,"domains":null,"enforced":false}"#,
            ),
        );
        let allowlist = api.allowlist().unwrap();
        assert_eq!(allowlist.domains, Vec::<AllowEntry>::new());
        assert_eq!(allowlist.config_patterns, Vec::<String>::new());
        server.join().unwrap();
    }

    #[test]
    fn add_posts_the_domain() {
        let dir = TempDir::new().unwrap();
        let (api, server) = serve_once(
            &dir,
            response("200 OK", r#"{"success":true,"domain":"example.com"}"#),
        );
        api.add("example.com").unwrap();
        let request = server.join().unwrap();
        assert!(
            request.starts_with("POST /services/filter/allowlist HTTP/1.1"),
            "{request}"
        );
        assert!(request.contains(r#"{"domain":"example.com"}"#), "{request}");
    }

    #[test]
    fn removing_an_unknown_domain_is_an_error_with_gvproxy_s_note() {
        let dir = TempDir::new().unwrap();
        let (api, _server) = serve_once(
            &dir,
            response(
                "200 OK",
                r#"{"success":false,"removed":false,"note":"Domain not found in dynamic allowlist"}"#,
            ),
        );
        let error = api.remove("example.com").unwrap_err().to_string();
        assert!(error.contains("Domain not found"), "{error}");
    }

    #[test]
    fn a_404_names_the_687_build() {
        let dir = TempDir::new().unwrap();
        let (api, _server) = serve_once(&dir, response("404 Not Found", "404 page not found\n"));
        let error = api.allowlist().unwrap_err().to_string();
        assert!(error.contains("#687"), "{error}");
        assert!(error.contains("SLUICE_GVPROXY"), "{error}");
    }

    #[test]
    fn a_chunked_reply_is_decoded() {
        assert_eq!(
            decode_chunked(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap(),
            b"hello world"
        );
        // A trailer section before the final empty line is legal.
        assert_eq!(
            decode_chunked(b"1\r\na\r\n0\r\nX-Trailer: value\r\n\r\n").unwrap(),
            b"a"
        );
        assert!(decode_chunked(b"5\r\nhello").is_err());
    }

    #[test]
    fn a_malformed_chunk_terminator_is_refused() {
        // The two bytes after the payload must be CRLF, not arbitrary
        // framing, or a corrupted stream would be parsed as content.
        assert!(decode_chunked(b"5\r\nhelloXX0\r\n\r\n").is_err());
        // A zero chunk still needs its final empty line.
        assert!(decode_chunked(b"0\r\n").is_err());
        assert_eq!(decode_chunked(b"0\r\n\r\n").unwrap(), Vec::<u8>::new());
        // Bytes after the terminator are not a trailer section.
        assert!(decode_chunked(b"0\r\n\r\nextra\r\n\r\n").is_err());
        assert!(decode_chunked(b"0\r\n\r\n\r\n").is_err());
    }

    #[test]
    fn a_reply_without_a_header_terminator_is_refused() {
        assert!(parse_response(b"HTTP/1.1 200 OK\n").is_err());
    }

    #[test]
    fn the_endpoint_mounts_under_the_services_path() {
        assert_eq!(API_BASE, "/services/filter");
    }
}
