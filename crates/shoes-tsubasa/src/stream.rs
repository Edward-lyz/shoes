//! Application-side async streams. No reader/writer tasks and no per-flow
//! descriptors. The session and application only exchange owned buffers.
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
};

pub(crate) const DATAGRAM_QUEUE: usize = 32;
// v2 leaves 64 bytes for packet numbering, frame headers and feedback.
// A report can always be sent separately. Preserve QUIC's minimum 1200
// on narrow configured paths, where the header alone needs at most 32.
pub(crate) const fn datagram_budget(packet: usize) -> usize {
    if packet < 1264 { 1200 } else { packet - 64 }
}
pub const MAX_DATAGRAM: usize = datagram_budget(1472 - crate::session::OVERHEAD - 7);
pub(crate) const DATAGRAM_AGE: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Default)]
pub(crate) struct State {
    pub(crate) input: BytesMut,
    pub(crate) output: BytesMut,
    pub(crate) datagrams_in: VecDeque<Bytes>,
    pub(crate) datagrams_out: VecDeque<(std::time::Instant, Bytes)>,
    pub(crate) sent_fin: bool,
    wrote: bool,
    pub(crate) recv_fin: bool,
    pub(crate) detached: bool,
    pub(crate) error: Option<io::ErrorKind>,
    pub(crate) consumed: u64,
    pub(crate) reader: Option<Waker>,
    pub(crate) writer: Option<Waker>,
}
pub(crate) struct Pipe {
    pub(crate) state: Mutex<State>,
    notify: Arc<Notify>,
    tx_limit: usize,
    pub(crate) udp: bool,
    max_datagram: usize,
}

pub struct Stream {
    pub(crate) pipe: Arc<Pipe>,
    pub(crate) owner: Option<crate::Client>,
}

impl Pipe {
    pub(crate) fn pair(
        notify: &Arc<Notify>,
        tx_limit: usize,
        udp: bool,
        max_packet: usize,
    ) -> (Arc<Pipe>, Stream) {
        let pipe = Arc::new(Pipe {
            state: Mutex::new(State::default()),
            notify: Arc::clone(notify),
            tx_limit,
            udp,
            max_datagram: datagram_budget(max_packet),
        });
        (Arc::clone(&pipe), Stream { pipe, owner: None })
    }
    pub(crate) fn fail(&self, kind: io::ErrorKind) {
        let mut state = self.state.lock();
        state.error.get_or_insert(kind);
        state.output.clear();
        state.datagrams_out.clear();
        let wake = [state.reader.take(), state.writer.take()];
        drop(state);
        for w in wake.into_iter().flatten() {
            w.wake();
        }
    }
}

impl Stream {
    pub fn is_udp(&self) -> bool {
        self.pipe.udp
    }
    pub fn max_datagram_size(&self) -> usize {
        self.pipe.max_datagram
    }

    /// One datagram per call. No retransmission of application datagrams.
    pub async fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        if !self.is_udp() || data.len() > self.max_datagram_size() {
            return Err(crate::invalid("invalid Tsubasa datagram size or stream"));
        }
        let mut s = self.pipe.state.lock();
        if let Some(e) = s.error {
            return Err(e.into());
        }
        if s.sent_fin {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // Datagram traffic has its own congestion control. Keep recent
        // game/voice packets in preference to an unbounded queue of stale ones.
        if s.datagrams_out.len() == DATAGRAM_QUEUE {
            s.datagrams_out.pop_front();
        }
        let wake = s.datagrams_out.is_empty();
        s.datagrams_out
            .push_back((std::time::Instant::now(), Bytes::copy_from_slice(data)));
        drop(s);
        if wake {
            self.pipe.notify.notify_one();
        }
        Ok(())
    }

    pub async fn recv_datagram(&self) -> io::Result<Bytes> {
        if !self.is_udp() {
            return Err(crate::invalid("not a datagram stream"));
        }
        poll_fn(|cx| {
            let mut s = self.pipe.state.lock();
            if let Some(d) = s.datagrams_in.pop_front() {
                return Poll::Ready(Ok(d));
            }
            if let Some(e) = s.error {
                return Poll::Ready(Err(e.into()));
            }
            if s.recv_fin {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            s.reader = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.is_udp() {
            return Poll::Ready(Err(crate::invalid(
                "datagram stream requires recv_datagram",
            )));
        }
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut s = self.pipe.state.lock();
        if !s.input.is_empty() {
            let n = s.input.len().min(dst.remaining());
            dst.put_slice(&s.input[..n]);
            s.input.advance(n);
            s.consumed += n as u64;
            drop(s);
            // A group of small reads can cross the connection threshold
            // before any one stream crosses its own threshold. Notify
            // coalesces concurrent readers into the same session wakeup.
            self.pipe.notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if let Some(e) = s.error {
            return Poll::Ready(Err(e.into()));
        }
        if s.recv_fin {
            return Poll::Ready(Ok(()));
        }
        s.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_udp() {
            return Poll::Ready(Err(crate::invalid(
                "datagram stream requires send_datagram",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut s = self.pipe.state.lock();
        if let Some(e) = s.error {
            return Poll::Ready(Err(e.into()));
        }
        if s.sent_fin {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = data
            .len()
            .min(self.pipe.tx_limit.saturating_sub(s.output.len()));
        if n == 0 {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let wake = s.output.is_empty();
        s.output.extend_from_slice(&data[..n]);
        s.wrote = true;
        drop(s);
        if wake {
            self.pipe.notify.notify_one();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.pipe.state.lock();
        if let Some(e) = s.error {
            return Poll::Ready(Err(e.into()));
        }
        if s.output.is_empty() && s.datagrams_out.is_empty() {
            return Poll::Ready(Ok(()));
        }
        s.writer = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        let mut s = self.pipe.state.lock();
        s.sent_fin = true;
        drop(s);
        self.pipe.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let mut s = self.pipe.state.lock();
        // When an application hands off its final upload and releases
        // both handles, continue flushing accepted bytes from the actor.
        // A dropped reader with a live client still cancels immediately.
        if !self.pipe.udp
            && s.wrote
            && s.consumed == 0
            && self
                .owner
                .as_ref()
                .is_some_and(|c| c.tx.strong_count() == 1)
        {
            s.sent_fin = true;
        }
        s.detached = true;
        drop(s);
        self.pipe.notify.notify_one();
    }
}
