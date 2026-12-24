use std::io::{Read, Write};
use std::net::TcpStream;

use bombyx_crypto::mldsa::{PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature, verify};
use bombyx_crypto::{Address, Keypair, SpendPolicy};
use bombyx_primitives::{Hash48, TaggedHasher, domain};

use crate::transport::{CT_LEN, CipherState, EK_LEN, Initiator, LEN_BYTES, Session, TransportError, random};

pub const SVC_VERSION: u8 = 1;
pub const MAX_CHUNK: usize = 64 * 1024;
pub const IDENTITY_LEN: usize = 1 + PUBLIC_KEY_LEN + SIGNATURE_LEN;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("bad service identity proof")]
    BadIdentity,
    #[error("service identity is {}, expected {}", got.0, want.0)]
    WrongService { got: Address, want: Address },
    #[error("connection truncated (no close frame)")]
    Truncated,
    #[error("io: {0}")]
    Io(String),
}

pub fn identity_msg(sid: &Hash48) -> Hash48 {
    let mut h = TaggedHasher::new(domain::SVC_AUTH);
    h.update(sid.as_bytes());
    h.finalize()
}

pub fn identity_proof(key: &Keypair, sid: &Hash48) -> Result<Vec<u8>, ChannelError> {
    let sig = key.sign(&identity_msg(sid)).map_err(|_| ChannelError::BadIdentity)?;
    let mut v = Vec::with_capacity(IDENTITY_LEN);
    v.push(SVC_VERSION);
    v.extend_from_slice(key.public_key().as_bytes());
    v.extend_from_slice(sig.as_bytes());
    Ok(v)
}

pub fn check_identity(proof: &[u8], sid: &Hash48) -> Result<Address, ChannelError> {
    if proof.len() != IDENTITY_LEN || proof[0] != SVC_VERSION {
        return Err(ChannelError::BadIdentity);
    }
    let pk = PublicKey::from_bytes(&proof[1..1 + PUBLIC_KEY_LEN]).map_err(|_| ChannelError::BadIdentity)?;
    let sig = Signature::from_bytes(&proof[1 + PUBLIC_KEY_LEN..]).map_err(|_| ChannelError::BadIdentity)?;
    if !verify(&pk, &identity_msg(sid), &sig).map_err(|_| ChannelError::BadIdentity)? {
        return Err(ChannelError::BadIdentity);
    }
    Ok(SpendPolicy::MlDsa65(pk).address())
}

fn io(e: std::io::Error) -> ChannelError {
    ChannelError::Io(e.to_string())
}

fn read_frame(r: &mut impl Read, rx: &mut CipherState, limit: usize) -> Result<Vec<u8>, ChannelError> {
    let mut enc = [0u8; LEN_BYTES];
    r.read_exact(&mut enc).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { ChannelError::Truncated } else { io(e) })?;
    let need = rx.frame_len(&enc, limit)?;
    let mut body = vec![0u8; need];
    r.read_exact(&mut body).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { ChannelError::Truncated } else { io(e) })?;
    Ok(rx.open(&enc, body)?)
}

pub struct SecureStream {
    tcp: TcpStream,
    session: Session,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    closed: bool,
    pub peer: Address,
}

impl SecureStream {
    pub fn connect(mut tcp: TcpStream, expect: Option<Address>) -> Result<Self, ChannelError> {
        let init = Initiator::new(random());
        tcp.write_all(init.message()).map_err(io)?;
        let mut ct = [0u8; CT_LEN];
        tcp.read_exact(&mut ct).map_err(io)?;
        let mut session = init.finish_service(&ct);
        let proof = read_frame(&mut tcp, &mut session.recv, IDENTITY_LEN)?;
        let peer = check_identity(&proof, &session.id)?;
        if let Some(want) = expect
            && want != peer
        {
            return Err(ChannelError::WrongService { got: peer, want });
        }
        Ok(Self { tcp, session, buf: Vec::new(), pos: 0, eof: false, closed: false, peer })
    }

    pub fn close(&mut self) -> Result<(), ChannelError> {
        if !self.closed {
            let f = self.session.send.seal(&[])?;
            self.tcp.write_all(&f).map_err(io)?;
            self.closed = true;
        }
        Ok(())
    }

    pub fn session_id(&self) -> Hash48 {
        self.session.id
    }
}

fn to_io(e: ChannelError) -> std::io::Error {
    let kind = match e {
        ChannelError::Truncated => std::io::ErrorKind::UnexpectedEof,
        _ => std::io::ErrorKind::InvalidData,
    };
    std::io::Error::new(kind, e.to_string())
}

impl Read for SecureStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.buf.len() {
            if self.eof || out.is_empty() {
                return Ok(0);
            }
            let f = read_frame(&mut self.tcp, &mut self.session.recv, MAX_CHUNK).map_err(to_io)?;
            if f.is_empty() {
                self.eof = true;
                return Ok(0);
            }
            self.buf = f;
            self.pos = 0;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Write for SecureStream {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.closed {
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "secure stream closed"));
        }
        let n = data.len().min(MAX_CHUNK);
        let f = self.session.send.seal(&data[..n]).map_err(|e| to_io(e.into()))?;
        self.tcp.write_all(&f)?;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

pub fn accept_blocking(mut tcp: TcpStream, key: &Keypair) -> Result<(TcpStream, Session), ChannelError> {
    let mut ek = [0u8; EK_LEN];
    tcp.read_exact(&mut ek).map_err(io)?;
    let (ct, mut s) = crate::transport::respond_service(&ek, random())?;
    tcp.write_all(&ct).map_err(io)?;
    let f = s.send.seal(&identity_proof(key, &s.id)?)?;
    tcp.write_all(&f).map_err(io)?;
    Ok((tcp, s))
}
