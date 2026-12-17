use super::*;

/// The transport [`SmbDriver`] hands to its workflow ([`simsmb::DriverTransport`]).
pub use simsmb::DriverTransport as MessageTransport;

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Waiting,
    Finished,
}

/// A socket-free synchronous driver for an entire async workflow. No runtime, timers or background tasks.
/// The caller enforces transport deadlines and drops the driver on I/O failure.
pub struct SmbDriver<F: Future> {
    inner: simsmb::Driver<F>,
    state: State,
}

impl<F: Future> std::fmt::Debug for SmbDriver<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SmbDriver")
    }
}

impl<F: Future> SmbDriver<F> {
    /// Build the workflow. It should await only SMB calls on the given transport. Nothing runs until
    /// [`Self::advance`].
    pub fn new(start: impl FnOnce(MessageTransport) -> F) -> Self {
        Self { inner: simsmb::Driver::new(start), state: State::Start }
    }

    /// Start with None, then pass a complete response for each Send or Receive.
    ///
    /// # Errors
    /// Returns `OutOfOrder` for invalid sequencing, which leaves the driver as it was, and `TooLarge` for
    /// oversized messages. `OutOfOrder` also ends a workflow that waits on anything but the SMB transport.
    pub fn advance(&mut self, response: Option<Vec<u8>>) -> Result<SmbStep<F::Output>> {
        if self.state != if response.is_some() { State::Waiting } else { State::Start } {
            return Err(CloudError::OutOfOrder);
        }
        if response.as_ref().is_some_and(|r| r.len() > simsmb::framing::MAX_FRAME_LEN) {
            return Err(CloudError::TooLarge);
        }
        let step = self.inner.advance(response).map_err(|_| CloudError::OutOfOrder);
        self.state = match step {
            Ok(simsmb::Step::Send(_) | simsmb::Step::Receive) => State::Waiting,
            _ => State::Finished,
        };
        Ok(match step? {
            simsmb::Step::Send(message) => SmbStep::Send(message),
            simsmb::Step::Receive => SmbStep::Receive,
            simsmb::Step::Done(output) => SmbStep::Done(output),
        })
    }
}
