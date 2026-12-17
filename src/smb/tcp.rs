use simsmb::framing::{FrameDecoder, frame};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, ToSocketAddrs},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const READ_BUFFER: usize = 64 * 1024;

/// Direct TCP (port 445) on a Tokio [`TcpStream`]: adds and strips the four-byte length header.
///
/// Only the connection attempt has a deadline. Bound each SMB call, for example with `tokio::time::timeout`, and
/// reconnect after a timeout. Messages larger than simsmb's default message limit are refused.
pub struct TokioTcpTransport {
    stream: TcpStream,
    decoder: FrameDecoder,
    buffer: Box<[u8]>,
}

impl std::fmt::Debug for TokioTcpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokioTcpTransport").finish_non_exhaustive()
    }
}

impl TokioTcpTransport {
    /// Connect within 30 seconds, for example to [`SmbConnection::endpoint`](super::SmbConnection::endpoint).
    ///
    /// # Errors
    /// Returns the connection error, or `TimedOut`.
    pub async fn connect(addr: impl ToSocketAddrs) -> io::Result<Self> {
        Self::connect_with_timeout(addr, CONNECT_TIMEOUT).await
    }

    /// Connect within `deadline`.
    ///
    /// # Errors
    /// Returns the connection error, or `TimedOut`.
    pub async fn connect_with_timeout(addr: impl ToSocketAddrs, deadline: Duration) -> io::Result<Self> {
        let stream = tokio::time::timeout(deadline, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SMB TCP connect timed out"))??;
        Ok(Self::new(stream))
    }

    /// Use an already connected stream.
    #[must_use]
    pub fn new(stream: TcpStream) -> Self {
        // Requests are small and answered one at a time; do not wait to coalesce them.
        let _ = stream.set_nodelay(true);
        let decoder = FrameDecoder::new(simsmb::Limits::default().max_message_bytes);
        Self { stream, decoder, buffer: vec![0; READ_BUFFER].into_boxed_slice() }
    }
}

impl simsmb::Transport for TokioTcpTransport {
    async fn send(&mut self, message: Vec<u8>) -> io::Result<()> {
        let framed = frame(&message).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.stream.write_all(&framed).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(message) = self.decoder.next_message().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))? {
                return Ok(message);
            }
            match self.stream.read(&mut self.buffer).await? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => self.decoder.extend(&self.buffer[..n]),
            }
        }
    }
}
