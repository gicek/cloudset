//! Scripted SMB peer. Feed raw messages without direct TCP headers.
//! Use for negotiation, malformed replies and connection failures. For authenticated
//! workflows use a live server because signatures are session-specific.

use crate::smb::SmbTransport;
use std::{collections::VecDeque, io};

/// An in-memory transport that serves queued replies and counts client messages.
/// No requests or credentials are retained.
#[derive(Default)]
pub struct MemorySmb {
    replies: VecDeque<io::Result<Vec<u8>>>,
    sent: usize,
}

impl std::fmt::Debug for MemorySmb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySmb").field("sent", &self.sent).field("remaining", &self.replies.len()).finish()
    }
}

impl MemorySmb {
    /// Queue a raw SMB response or simulated transport failure.
    pub fn push(&mut self, reply: io::Result<Vec<u8>>) {
        self.replies.push_back(reply)
    }

    /// Number of messages sent by the client.
    #[must_use]
    pub fn sent(&self) -> usize {
        self.sent
    }
}

#[async_trait::async_trait]
impl SmbTransport for &mut MemorySmb {
    async fn send_message(&mut self, _: &[u8]) -> io::Result<()> {
        self.sent += 1;
        Ok(())
    }

    async fn recv_message(&mut self) -> io::Result<Vec<u8>> {
        self.replies.pop_front().unwrap_or_else(|| Err(io::ErrorKind::UnexpectedEof.into()))
    }
}
