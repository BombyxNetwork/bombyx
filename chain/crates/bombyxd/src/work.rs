use std::collections::VecDeque;
use std::sync::Mutex;

use bombyx_chain::MinedOutcome;
use bombyx_consensus::{Certificate, HEADER_LEN, Header, MAX_CERTIFICATE_BYTES, MEntry};
use bombyx_crypto::Address;
use bombyx_net::{MinedTemplate, NodeHandle};
use bombyx_primitives::Hash48;
use bombyx_tx::codec::Reader;

use crate::Result;

pub const TEMPLATE_CACHE: usize = 32;

#[derive(Default)]
pub struct Templates {
    issued: Mutex<VecDeque<(Hash48, MinedTemplate)>>,
}

impl Templates {
    pub fn issue(&self, n: &NodeHandle, payee: Address) -> Result<MinedTemplate> {
        let t = n.mined_template(payee)?;
        let id = t.header.challenge();
        let mut q = self.issued.lock().map_err(|_| "template cache poisoned".to_string())?;
        if !q.iter().any(|(k, _)| *k == id) {
            if q.len() >= TEMPLATE_CACHE {
                q.pop_front();
            }
            q.push_back((id, t.clone()));
        }
        Ok(t)
    }

    pub fn complete(&self, header: &Header) -> Result<MEntry> {
        let id = header.challenge();
        let q = self.issued.lock().map_err(|_| "template cache poisoned".to_string())?;
        let (_, t) = q.iter().find(|(k, _)| *k == id).ok_or("unknown or expired template")?;
        if t.header.encode_base() != header.encode_base() {
            return Err("unknown or expired template".into());
        }
        let mut h = t.header;
        h.statement_commitment = header.statement_commitment;
        Ok(MEntry { header: h, coinbase: t.coinbase.clone(), vote_pk: t.vote_pk.clone() })
    }

    pub fn submit(&self, n: &NodeHandle, header: &Header, cert: Certificate) -> Result<(Hash48, MinedOutcome)> {
        let e = self.complete(header)?;
        let id = e.id();
        Ok((id, n.submit_mined(e, cert)?))
    }
}

pub fn parse_work(header_hex: &str, version: u16, cert_hex: &str) -> Result<(Header, Certificate)> {
    if header_hex.len() != 2 * HEADER_LEN {
        return Err(format!("header must be {HEADER_LEN} bytes"));
    }
    if cert_hex.len() > 2 * MAX_CERTIFICATE_BYTES {
        return Err(format!("certificate exceeds {MAX_CERTIFICATE_BYTES} bytes"));
    }
    let hb = hex::decode(header_hex).map_err(|e| format!("header hex: {e}"))?;
    let mut r = Reader::new(&hb);
    let header = Header::read(&mut r).map_err(|e| format!("header: {e}"))?;
    r.finish().map_err(|e| format!("header: {e}"))?;
    let proof = hex::decode(cert_hex).map_err(|e| format!("certificate hex: {e}"))?;
    Ok((header, Certificate { version, proof }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
