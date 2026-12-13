use super::*;
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

#[derive(Default)]
struct Exchange {
    sent: Option<Vec<u8>>,
    received: Option<Vec<u8>>,
    waiting: bool,
}

/// Message adapter supplied by [`SmbDriver`].
pub struct MessageTransport(Arc<Mutex<Exchange>>);
impl std::fmt::Debug for MessageTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageTransport")
    }
}

#[async_trait::async_trait]
impl SmbTransport for MessageTransport {
    async fn send_message(&mut self, message: &[u8]) -> io::Result<()> {
        let mut ex = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if ex.sent.is_some() {
            return Err(io::Error::other("unexpected concurrent SMB send"));
        }
        ex.sent = Some(message.to_vec());
        Ok(())
    }

    async fn recv_message(&mut self) -> io::Result<Vec<u8>> {
        poll_fn(|_| {
            let mut ex = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(data) = ex.received.take() {
                Poll::Ready(Ok(data))
            } else {
                ex.waiting = true;
                Poll::Pending
            }
        })
        .await
    }
}

/// One raw SMB message at a time, excluding the four-byte direct TCP header.
pub enum SmbStep<T> {
    /// Send this message, then supply one server message.
    Send(Vec<u8>),
    /// Supply another server message without sending (pending request).
    Receive,
    /// The workflow completed.
    Done(T),
}

impl<T> std::fmt::Debug for SmbStep<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(data) => f.debug_tuple("Send").field(&data.len()).finish(),
            Self::Receive => f.write_str("Receive"),
            Self::Done(_) => f.write_str("Done"),
        }
    }
}

/// A socket-free synchronous driver for an entire async workflow. No background tasks.
/// The caller enforces transport deadlines and drops the driver on I/O failure.
pub struct SmbDriver<F> {
    exchange: Arc<Mutex<Exchange>>,
    future: Option<Pin<Box<F>>>,
    timer: tokio::runtime::Runtime,
}

impl<F> std::fmt::Debug for SmbDriver<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SmbDriver")
    }
}

impl<F: Future> SmbDriver<F> {
    /// Build outside a running Tokio runtime. The workflow should await only SMB calls.
    ///
    /// # Errors
    /// Returns an I/O error if the timer runtime cannot start.
    pub fn new(start: impl FnOnce(MessageTransport) -> F) -> io::Result<Self> {
        let exchange = Arc::new(Mutex::new(Exchange::default()));
        let timer = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
        let future = Some(Box::pin(start(MessageTransport(exchange.clone()))));
        Ok(Self { exchange, future, timer })
    }

    /// Start with None, then pass a complete response for each Send or Receive.
    ///
    /// # Errors
    /// Returns `OutOfOrder` for invalid sequencing and `TooLarge` for oversized messages.
    pub fn advance(&mut self, response: Option<Vec<u8>>) -> Result<SmbStep<F::Output>> {
        let future = self.future.as_mut().ok_or(CloudError::OutOfOrder)?;
        {
            let mut ex = self.exchange.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if ex.waiting != response.is_some() {
                return Err(CloudError::OutOfOrder);
            }
            if response.as_ref().is_some_and(|r| r.len() > 0xffffff) {
                return Err(CloudError::TooLarge);
            }
            ex.received = response;
            ex.waiting = false;
        }
        let _guard = self.timer.enter();
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            self.future = None;
            return Ok(SmbStep::Done(output));
        }
        let mut ex = self.exchange.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !ex.waiting {
            self.future = None;
            return Err(CloudError::OutOfOrder);
        }
        Ok(ex.sent.take().map_or(SmbStep::Receive, SmbStep::Send))
    }
}
