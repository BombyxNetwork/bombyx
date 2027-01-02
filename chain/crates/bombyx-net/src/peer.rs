use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::timeout;

use crate::message::{MAX_FRAME, MAX_HANDSHAKE_FRAME, Message, PROTOCOL_VERSION, Version};
use crate::node::{Event, Shared};
use crate::transport::{CT_LEN, CipherState, EK_LEN, Initiator, LEN_BYTES, Session, TransportError, random, respond};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
pub const PING_EVERY: Duration = Duration::from_secs(60);
pub const OUT_QUEUE: usize = 4096;
pub const MAX_QUEUED_BYTES: usize = 48 * 1024 * 1024;
pub const INBOUND_PERMIT_UNIT: usize = 64 * 1024;
pub const INBOUND_PEER_PERMITS: usize = 256; // 16 MiB per peer via async backpressure
pub const INBOUND_GLOBAL_PERMITS: usize = 1024; // 64 MiB global via async backpressure
pub const MAX_CONCURRENT_HANDSHAKES: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("decode: {0}")]
    Decode(#[from] bombyx_tx::DecodeError),
    #[error("handshake: {0}")]
    Handshake(&'static str),
    #[error("connected to self")]
    SelfConnect,
    #[error("timeout")]
    Timeout,
    #[error("node stopped")]
    Closed,
}

pub(crate) struct Link {
    out: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    _close: tokio::sync::oneshot::Sender<()>,
}

impl Link {
    pub(crate) fn enqueue(&self, b: Vec<u8>) -> bool {
        enqueue(&self.out, &self.queued, b)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.out.is_closed()
    }
}

pub(crate) fn enqueue(tx: &mpsc::Sender<Vec<u8>>, queued: &AtomicUsize, b: Vec<u8>) -> bool {
    let n = b.len();
    if queued.load(Ordering::Relaxed).saturating_add(n) > MAX_QUEUED_BYTES {
        return false;
    }
    queued.fetch_add(n, Ordering::Relaxed);
    if tx.try_send(b).is_err() {
        queued.fetch_sub(n, Ordering::Relaxed);
        return false;
    }
    true
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, cs: &mut CipherState, plain: &[u8]) -> Result<(), NetError> {
    let f = cs.seal(plain)?;
    w.write_all(&f).await?;
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, cs: &mut CipherState, limit: usize) -> Result<Vec<u8>, NetError> {
    let mut enc = [0u8; LEN_BYTES];
    r.read_exact(&mut enc).await?;
    let need = cs.frame_len(&enc, limit)?;
    let mut body = vec![0u8; need];
    r.read_exact(&mut body).await?;
    Ok(cs.open(&enc, body)?)
}

async fn handshake(rd: &mut OwnedReadHalf, wr: &mut OwnedWriteHalf, inbound: bool, sh: &Shared) -> Result<(Session, Version), NetError> {
    let mut s = if inbound {
        let mut ek = [0u8; EK_LEN];
        rd.read_exact(&mut ek).await?;
        let slot = sh.handshake_sem.clone().acquire_owned().await.map_err(|_| NetError::Closed)?;
        let chain_id = sh.chain_id;
        let (ct, s) = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            respond(&chain_id, &ek, random())
        })
        .await
        .map_err(|_| NetError::Closed)??;
        wr.write_all(&ct).await?;
        s
    } else {
        let i = Initiator::new(random());
        wr.write_all(i.message()).await?;
        let mut ct = [0u8; CT_LEN];
        rd.read_exact(&mut ct).await?;
        i.finish(&sh.chain_id, &ct)
    };
    write_frame(wr, &mut s.send, &Message::Version(sh.version()).encode()).await?;
    let v = match Message::decode(&read_frame(rd, &mut s.recv, MAX_HANDSHAKE_FRAME).await?)? {
        Message::Version(v) => v,
        _ => return Err(NetError::Handshake("expected version")),
    };
    if v.protocol != PROTOCOL_VERSION {
        return Err(NetError::Handshake("protocol version"));
    }
    if v.genesis != sh.genesis {
        return Err(NetError::Handshake("genesis mismatch"));
    }
    if v.nonce == sh.nonce {
        return Err(NetError::SelfConnect);
    }
    write_frame(wr, &mut s.send, &Message::Verack.encode()).await?;
    match Message::decode(&read_frame(rd, &mut s.recv, MAX_HANDSHAKE_FRAME).await?)? {
        Message::Verack => Ok((s, v)),
        _ => Err(NetError::Handshake("expected verack")),
    }
}

pub(crate) async fn run_peer(
    stream: TcpStream,
    addr: SocketAddr,
    inbound: bool,
    sh: Arc<Shared>,
    events: mpsc::Sender<Event>,
    pre_guard: Option<Box<dyn Send>>,
    count_inbound: bool,
) -> Result<(), NetError> {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    let (sess, version) =
        timeout(HANDSHAKE_TIMEOUT, handshake(&mut rd, &mut wr, inbound, &sh)).await.map_err(|_| NetError::Timeout)??;
    drop(pre_guard);
    struct InboundCount(Arc<Shared>, bool);
    impl Drop for InboundCount {
        fn drop(&mut self) {
            if self.1 {
                self.0.inbound.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    if count_inbound {
        sh.inbound.fetch_add(1, Ordering::Relaxed);
    }
    let _inbound_count = InboundCount(sh.clone(), count_inbound);
    let peer = sh.next_peer.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<Vec<u8>>(OUT_QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    let weak = tx.downgrade();
    let (close, closed) = tokio::sync::oneshot::channel();
    events
        .send(Event::Connected { peer, addr, inbound, version, link: Link { out: tx, queued: queued.clone(), _close: close } })
        .await
        .map_err(|_| NetError::Closed)?;
    let peer_sem = Arc::new(Semaphore::new(INBOUND_PEER_PERMITS));
    let Session { send, recv, .. } = sess;
    let res = tokio::select! {
        r = reader(rd, recv, peer, &events, weak, &queued, &sh.inbound_sem, &peer_sem) => r,
        r = writer(wr, send, rx, &queued) => r,
        _ = closed => Ok(()),
    };
    let _ = events.send(Event::Gone { peer, why: res.as_ref().err().map(ToString::to_string) }).await;
    res
}

#[allow(clippy::too_many_arguments)]
async fn reader(
    mut rd: OwnedReadHalf,
    mut cs: CipherState,
    peer: u64,
    events: &mpsc::Sender<Event>,
    weak: mpsc::WeakSender<Vec<u8>>,
    queued: &AtomicUsize,
    global_sem: &Arc<Semaphore>,
    peer_sem: &Arc<Semaphore>,
) -> Result<(), NetError> {
    loop {
        let buf = timeout(IDLE_TIMEOUT, read_frame(&mut rd, &mut cs, MAX_FRAME)).await.map_err(|_| NetError::Timeout)??;
        let permits = u32::try_from(buf.len().div_ceil(INBOUND_PERMIT_UNIT).min(INBOUND_PEER_PERMITS)).unwrap_or(1).max(1);
        match Message::decode(&buf)? {
            Message::Ping(n) => {
                if let Some(s) = weak.upgrade() {
                    let _ = enqueue(&s, queued, Message::Pong(n).encode());
                }
            }
            Message::Pong(_) => {}
            Message::Version(_) | Message::Verack => return Err(NetError::Handshake("repeated handshake message")),
            msg => {
                // Apply async backpressure rather than disconnecting fast honest syncing peers.
                let peer_permit: OwnedSemaphorePermit = peer_sem.clone().acquire_many_owned(permits).await.map_err(|_| NetError::Closed)?;
                let global_permit: OwnedSemaphorePermit = global_sem.clone().acquire_many_owned(permits).await.map_err(|_| NetError::Closed)?;
                events.send(Event::Msg { peer, msg, _permits: (peer_permit, global_permit) }).await.map_err(|_| NetError::Closed)?;
            }
        }
    }
}

async fn writer(
    mut wr: OwnedWriteHalf,
    mut cs: CipherState,
    mut rx: mpsc::Receiver<Vec<u8>>,
    queued: &AtomicUsize,
) -> Result<(), NetError> {
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    loop {
        tokio::select! {
            m = rx.recv() => match m {
                Some(b) => {
                    write_frame(&mut wr, &mut cs, &b).await?;
                    queued.fetch_sub(b.len(), Ordering::Relaxed);
                }
                None => {
                    let _ = wr.shutdown().await;
                    return Ok(());
                }
            },
            _ = ping.tick() => {
                write_frame(&mut wr, &mut cs, &Message::Ping(u64::from_le_bytes(random())).encode()).await?;
            }
        }
    }
}
