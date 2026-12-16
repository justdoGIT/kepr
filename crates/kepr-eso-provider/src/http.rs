// http.rs — the ESO provider's HTTP limits and thin wrappers over
// `kepr_core::http_lite` (the parsing and response writing moved there in
// T11.19 so `kepr serve` shares it). server.rs keeps routing and the
// daemon calls.

use std::io::{self, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub use kepr_core::http_lite::{ct_eq, HttpRequest};
#[cfg(test)]
pub use kepr_core::http_lite::{read_bounded_line, MAX_HEADER_BYTES};

pub const MAX_BODY_BYTES: usize = 65_536; // 64 KB max HTTP body
pub const MAX_BATCH_KEYS: usize = 100; // max keys per batch request

/// Parse a minimal HTTP request. Only handles what ESO sends — no
/// chunked encoding, no keep-alive, no multi-line headers.
pub fn parse_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let request = kepr_core::http_lite::parse_request(&*stream, MAX_BODY_BYTES)?;
    let mut has_length = false;
    let mut has_auth = false;
    for (name, value) in &request.headers {
        match name.as_str() {
            "transfer-encoding" => return Err("Transfer-Encoding is unsupported".into()),
            "content-length" => {
                if has_length
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || value.parse::<usize>().ok() != Some(request.body.len())
                {
                    return Err("invalid Content-Length".into());
                }
                has_length = true;
            }
            "authorization" => {
                if has_auth || request.authorization.as_ref() != Some(value) {
                    return Err("invalid Authorization header".into());
                }
                has_auth = true;
            }
            _ => {}
        }
    }
    Ok(request)
}

pub struct ResponseWriter<'a> {
    stream: &'a TcpStream,
    until: Instant,
}

impl<'a> ResponseWriter<'a> {
    pub fn new(stream: &'a TcpStream) -> Self {
        Self {
            stream,
            until: Instant::now() + Duration::from_secs(30),
        }
    }
}

impl Write for ResponseWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(crate::time_left(self.until)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub fn write_response(
    writer: &mut impl std::io::Write,
    status: u16,
    body: &str,
) -> Result<(), String> {
    kepr_core::http_lite::write_response_with(
        writer,
        status,
        &[("X-Content-Type-Options", "nosniff")],
        body.as_bytes(),
    )
}
