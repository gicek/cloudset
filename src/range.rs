//! Byte ranges for [`crate::Client::read_range`]: the request headers and the checks on a partial response, shared by
//! every provider.
//!
//! A range is cut to the size the handle knows before anything is sent, so a compliant server never has a reason to
//! answer with less than what was asked. A 206 must cover exactly the bytes requested; a 200 means the server ignored
//! the range, and is refused instead of sliced, so that a large file is never downloaded whole for a few bytes of it.
//!
//! The first byte alone is never asked for as `bytes=0-0`: sabre/dav, and so Nextcloud and ownCloud, read a last
//! position of 0 as "to the end" and send the whole file. Two bytes are requested instead and one is returned.

use crate::entry::Entry;
use crate::error::CloudError;
use crate::http::{HttpResponse, Limits};

/// A range that needs a request: at least one byte, inside the file as far as its size is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    offset: u64,
    /// Bytes to return.
    len: usize,
    /// Bytes to request: `len`, or one more for the first byte alone.
    ask: usize,
    /// The file size the handle was opened with.
    size: Option<u64>,
}

impl Span {
    /// The part of `len` bytes at `offset` that lies inside the file; `None` when there is nothing to fetch. A range
    /// longer than [`Limits::max_body_bytes`] could not be returned and reports [`CloudError::TooLarge`].
    pub(crate) fn plan(entry: &Entry, offset: u64, len: usize, limits: &Limits) -> Result<Option<Self>, CloudError> {
        if len > limits.max_body_bytes {
            return Err(CloudError::TooLarge);
        }
        let len = match entry.size {
            Some(size) => usize::try_from(size.saturating_sub(offset)).map_or(len, |rest| rest.min(len)),
            None => len,
        };
        // An offset so large that the last byte has no position is past the end of any file.
        if len == 0 || offset.checked_add(len as u64 - 1).is_none() {
            return Ok(None);
        }
        let widen = offset == 0 && len == 1 && entry.size != Some(1) && limits.max_body_bytes > 1;
        Ok(Some(Self { offset, len, ask: len + usize::from(widen), size: entry.size }))
    }

    /// `Range`, and `Accept-Encoding: identity`: a range counts bytes of the encoded representation, and HTTP stacks
    /// that ask for compression on their own would get ranges of the compressed file.
    pub(crate) fn headers(&self) -> [(String, String); 2] {
        let last = self.offset.saturating_add(self.ask as u64 - 1);
        [("Range".into(), format!("bytes={}-{last}", self.offset)), ("Accept-Encoding".into(), "identity".into())]
    }

    /// Whether [`Self::extract`] interprets this status; every other status is the provider's own error.
    pub(crate) fn answers(status: u16) -> bool {
        matches!(status, 200 | 206 | 416)
    }

    /// The bytes of a 206, 200 or 416 response.
    pub(crate) fn extract(&self, response: HttpResponse) -> Result<Vec<u8>, CloudError> {
        match response.status {
            206 => {
                let (first, last, total) =
                    response.header("Content-Range").and_then(parse_content_range).ok_or(CloudError::InvalidResponse("content range"))?;
                if total.is_some() && self.size.is_some() && total != self.size {
                    return Err(CloudError::StaleHandle);
                }
                let received = response.body.len();
                if first != self.offset || received == 0 || received > self.ask || last != first + (received as u64 - 1) {
                    return Err(CloudError::InvalidResponse("range"));
                }
                // Fewer bytes than asked for are only right at the end of the file.
                if received < self.ask && total != Some(last + 1) {
                    return Err(CloudError::InvalidResponse("short range"));
                }
                let mut data = response.body;
                data.truncate(self.len);
                Ok(data)
            }
            200 => Err(CloudError::UnsupportedRange),
            // The range starts past the end. With a known size it was inside the file when the handle was opened.
            416 if self.size.is_some() => Err(CloudError::StaleHandle),
            416 => Ok(Vec::new()),
            _ => Err(CloudError::InvalidResponse("range status")),
        }
    }
}

/// `bytes <first>-<last>/<total or *>` (RFC 9110 §14.4).
fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let (unit, rest) = value.trim().split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (span, total) = rest.trim().split_once('/')?;
    let (first, last) = span.split_once('-')?;
    let number = |text: &str| text.bytes().all(|b| b.is_ascii_digit()).then(|| text.parse::<u64>().ok()).flatten();
    let (first, last) = (number(first)?, number(last)?);
    let total = if total == "*" { None } else { Some(number(total)?) };
    (first <= last && total.is_none_or(|total| last < total)).then_some((first, last, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::RemotePath;

    fn entry(size: Option<u64>) -> Entry {
        Entry { path: RemotePath::parse("a").unwrap(), is_dir: false, size, modified_at: None, revision: None }
    }

    fn span(size: Option<u64>, offset: u64, len: usize) -> Option<Span> {
        Span::plan(&entry(size), offset, len, &Limits::default()).unwrap()
    }

    fn partial(range: &str, body: &[u8]) -> HttpResponse {
        HttpResponse::new(206).with_header("Content-Range", range).with_body(body)
    }

    #[test]
    fn plans_stay_inside_the_file() {
        assert_eq!(span(Some(10), 4, 3).unwrap().headers()[0].1, "bytes=4-6");
        assert_eq!(span(Some(10), 4, 100).unwrap().headers()[0].1, "bytes=4-9", "cut at the end of the file");
        assert_eq!(span(None, 4, 100).unwrap().headers()[0].1, "bytes=4-103");
        for nothing in [span(Some(10), 10, 5), span(Some(10), 99, 5), span(Some(0), 0, 5), span(Some(10), 0, 0), span(None, u64::MAX, 2)] {
            assert_eq!(nothing, None);
        }
        assert_eq!(span(Some(10), 0, 1).unwrap().headers()[0].1, "bytes=0-1", "never bytes=0-0");
        assert_eq!(span(None, 0, 1).unwrap().headers()[0].1, "bytes=0-1");
        assert_eq!(span(Some(1), 0, 1).unwrap().headers()[0].1, "bytes=0-0", "the whole file either way");
        assert_eq!(span(Some(10), 1, 1).unwrap().headers()[0].1, "bytes=1-1");
        let limits = Limits::default().with_max_body_bytes(8);
        assert_eq!(Span::plan(&entry(Some(100)), 0, 9, &limits), Err(CloudError::TooLarge));
        assert!(Span::plan(&entry(Some(100)), 0, 8, &limits).unwrap().is_some());
    }

    #[test]
    fn partial_responses_must_be_the_bytes_asked_for() {
        let known = span(Some(10), 4, 3).unwrap();
        assert_eq!(known.extract(partial("bytes 4-6/10", b"abc")).unwrap(), b"abc");
        assert_eq!(known.extract(partial("BYTES 4-6/*", b"abc")).unwrap(), b"abc");
        assert_eq!(known.extract(partial("bytes 4-6/11", b"abc")), Err(CloudError::StaleHandle), "another size: another version");
        assert_eq!(known.extract(HttpResponse::new(416)), Err(CloudError::StaleHandle), "the file shrank");
        assert_eq!(known.extract(HttpResponse::new(200).with_body(vec![0; 10])), Err(CloudError::UnsupportedRange));
        for (range, body) in [
            ("bytes 0-2/10", &b"abc"[..]), // another offset
            ("bytes 4-6/10", b"ab"),       // body shorter than the range it names
            ("bytes 4-7/10", b"abcd"),     // more than asked for
            ("bytes 4-5/10", b"ab"),       // short, and not at the end
            ("bytes 4-6", b"abc"),
            ("bytes 6-4/10", b"abc"),
            ("bytes 4-6/5", b"abc"),
            ("items 4-6/10", b"abc"),
            ("bytes +4-6/10", b"abc"),
        ] {
            assert!(matches!(known.extract(partial(range, body)), Err(CloudError::InvalidResponse(_))), "{range}");
        }
        assert!(matches!(known.extract(HttpResponse::new(206).with_body(b"abc".to_vec())), Err(CloudError::InvalidResponse(_))));

        let first = span(Some(10), 0, 1).unwrap();
        assert_eq!(first.extract(partial("bytes 0-1/10", b"ab")).unwrap(), b"a", "two bytes asked for, one returned");
        assert_eq!(span(None, 0, 1).unwrap().extract(partial("bytes 0-0/1", b"a")).unwrap(), b"a", "a file of one byte");

        let unknown = span(None, 4, 100).unwrap();
        assert_eq!(unknown.extract(partial("bytes 4-9/10", b"abcdef")).unwrap(), b"abcdef", "short at the end of the file");
        assert!(matches!(unknown.extract(partial("bytes 4-9/*", b"abcdef")), Err(CloudError::InvalidResponse(_))), "end unknown");
        assert_eq!(unknown.extract(HttpResponse::new(416)).unwrap(), b"", "past the end");
    }
}
