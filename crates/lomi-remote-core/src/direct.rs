//! The direct path (plan-1.0 P6, `03-protokol.md` section 11), sans-I/O pieces shared by the
//! device core and the Host listener: which addresses are allowed, TCP framing, the first frame
//! and the bindings that tie an advertised listener to the Host key.
//!
//! The direct path carries the same Noise tunnel as the relay. Its transport is plain TCP with
//! `length(u32 BE) | bytes` frames; confidentiality and authentication are Noise's.
use lomi_remote_crypto::MAX_TUNNEL_CIPHERTEXT;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

/// Largest frame either side accepts: one Noise message, as on the relay.
pub const MAX_FRAME: usize = MAX_TUNNEL_CIPHERTEXT;
/// The first frame is `circuitId | nonce | hostId | selector | message 1`; message 1 is 32 bytes.
/// Header plus Noise message 1 (ephemeral X25519 + ephemeral X-Wing key, no payload).
pub const FIRST_FRAME_MAX: usize = FIRST_HEAD + 32 + lomi_remote_crypto::kem::PUBLIC_KEY_LEN;
const FIRST_HEAD: usize = 16 + 16 + 16 + 32;
/// A client gives up on a TCP connect after this long (the race has the relay meanwhile).
pub const CONNECT_MS: u64 = 3_000;
/// At most this many endpoints are tried at once.
pub const MAX_ATTEMPTS: usize = 3;

/// Where an address sits. Only these two are ever bound, advertised or dialled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// RFC 1918, IPv4 link-local (169.254/16, usable without a scope id) and ULA fc00::/7.
    Private,
    /// 100.64.0.0/10 and fd7a:115c:a1e0::/48.
    Tailscale,
}

/// `None` for everything else: public, loopback, unspecified, multicast and IPv6 link-local
/// (it needs a scope id an advertisement cannot carry).
pub fn classify(ip: IpAddr) -> Option<Scope> {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let o = a.octets();
            if o[0] == 100 && (o[1] & 0xc0) == 64 {
                Some(Scope::Tailscale)
            } else if a.is_private() || a.is_link_local() {
                Some(Scope::Private)
            } else {
                None
            }
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                Some(Scope::Tailscale)
            } else if (s[0] & 0xfe00) == 0xfc00 {
                Some(Scope::Private)
            } else {
                None
            }
        }
    }
}

pub fn allowed(ip: IpAddr) -> bool {
    classify(ip).is_some()
}

/// Binds an advertised listener to the Host key (and id): a listing cached for another key does
/// not match the pin of the current one.
pub fn listener_id(host_id: &[u8; 16], host_fingerprint: &[u8; 32]) -> [u8; 16] {
    let d = Sha256::new()
        .chain_update(b"lomi-remote/direct-listener")
        .chain_update(host_id)
        .chain_update(host_fingerprint)
        .finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// What the first frame shows of the device instead of its fingerprint, which the prologue needs
/// but a bystander on the LAN should not read. The Host tries it against its device list. It
/// covers the circuit id and the nonce, so a captured first frame is good for exactly that
/// circuit and nonce (the Host also refuses a nonce it saw recently).
pub fn selector(
    circuit: &[u8; 16],
    nonce: &[u8; 16],
    host_id: &[u8; 16],
    device_fingerprint: &[u8; 32],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"lomi-remote/direct-selector")
        .chain_update(circuit)
        .chain_update(nonce)
        .chain_update(host_id)
        .chain_update(device_fingerprint)
        .finalize()
        .into()
}

/// `length(u32 BE) | payload`.
pub fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A frame header named a size that is zero or above the limit: the connection is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadFrame;

/// Reassembles frames from the TCP byte stream. Never holds more than one frame plus what one
/// `push` brought, and refuses an oversize header before its body arrives.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    limit: usize,
}
impl FrameReader {
    pub fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit: limit.min(MAX_FRAME),
        }
    }
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }
    /// Changes the frame limit (the Host reads the first frame under a tighter one).
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.min(MAX_FRAME);
    }
    /// The next complete frame, `Ok(None)` when more bytes are needed.
    pub fn pop(&mut self) -> Result<Option<Vec<u8>>, BadFrame> {
        let Some(head) = self.buf.first_chunk::<4>() else {
            return Ok(None);
        };
        let n = u32::from_be_bytes(*head) as usize;
        if n == 0 || n > self.limit {
            return Err(BadFrame);
        }
        if self.buf.len() < 4 + n {
            return Ok(None);
        }
        let rest = self.buf.split_off(4 + n);
        let mut frame = std::mem::replace(&mut self.buf, rest);
        frame.drain(..4);
        Ok(Some(frame))
    }
}

/// The client's first frame (`03-protokol.md` section 11, plus the selector the prologue needs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct First {
    pub circuit: [u8; 16],
    pub nonce: [u8; 16],
    pub host_id: [u8; 16],
    pub selector: [u8; 32],
    /// Noise message 1.
    pub message1: Vec<u8>,
}
impl First {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIRST_HEAD + self.message1.len());
        out.extend_from_slice(&self.circuit);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.host_id);
        out.extend_from_slice(&self.selector);
        out.extend_from_slice(&self.message1);
        out
    }
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() <= FIRST_HEAD || bytes.len() > FIRST_FRAME_MAX {
            return None;
        }
        let at = |i: usize, n: usize| &bytes[i..i + n];
        Some(Self {
            circuit: at(0, 16).try_into().ok()?,
            nonce: at(16, 16).try_into().ok()?,
            host_id: at(32, 16).try_into().ok()?,
            selector: at(48, 32).try_into().ok()?,
            message1: bytes[FIRST_HEAD..].to_vec(),
        })
    }
}

/// Which way a tunnel reached the Host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Path {
    Relay,
    Direct,
}
impl Path {
    pub fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Direct => "direct",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "relay" => Some(Self::Relay),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

/// What the Host advertised (`DirectEndpoints`), checked against the pinned key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub port: u16,
    pub addresses: Vec<IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_private_and_tailscale_addresses_are_allowed() {
        for ok in [
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.255",
            "192.168.1.9",
            "169.254.3.3",
            "fd00::1",
            "fc00::1",
        ] {
            assert_eq!(classify(ip(ok)), Some(Scope::Private), "{ok}");
        }
        for ok in ["100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0::5"] {
            assert_eq!(classify(ip(ok)), Some(Scope::Tailscale), "{ok}");
        }
        for no in [
            "8.8.8.8",
            "172.32.0.1",
            "172.15.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "2001:db8::1",
            "fb00::1",
            "fe00::1",
        ] {
            assert_eq!(classify(ip(no)), None, "{no}");
        }
        // An IPv4-mapped public address is judged as the IPv4 one.
        assert!(!allowed(ip("::ffff:8.8.8.8")));
        assert!(allowed(ip("::ffff:192.168.0.1")));
    }

    #[test]
    fn frames_reassemble_and_oversize_is_refused_at_the_header() {
        let mut r = FrameReader::new(100);
        let mut wire = frame(b"abc");
        wire.extend(frame(&[9; 100]));
        for chunk in wire.chunks(3) {
            r.push(chunk);
        }
        assert_eq!(r.pop(), Ok(Some(b"abc".to_vec())));
        assert_eq!(r.pop(), Ok(Some(vec![9; 100])));
        assert_eq!(r.pop(), Ok(None));
        let mut r = FrameReader::new(100);
        r.push(&101u32.to_be_bytes()); // no body needed to refuse it
        assert_eq!(r.pop(), Err(BadFrame));
        let mut r = FrameReader::new(100);
        r.push(&0u32.to_be_bytes());
        assert_eq!(r.pop(), Err(BadFrame));
        let mut r = FrameReader::new(usize::MAX);
        r.push(&(MAX_FRAME as u32 + 1).to_be_bytes());
        assert_eq!(r.pop(), Err(BadFrame), "capped at one Noise message");
    }

    #[test]
    fn first_frame_round_trips_and_rejects_bad_sizes() {
        let f = First {
            circuit: [1; 16],
            nonce: [2; 16],
            host_id: [3; 16],
            selector: [4; 32],
            message1: vec![5; 32],
        };
        assert_eq!(First::parse(&f.encode()), Some(f.clone()));
        assert_eq!(First::parse(&f.encode()[..FIRST_HEAD]), None);
        assert_eq!(First::parse(&vec![0; FIRST_FRAME_MAX + 1]), None);
    }

    #[test]
    fn bindings_depend_on_every_input() {
        let l = listener_id(&[1; 16], &[2; 32]);
        assert_ne!(l, listener_id(&[9; 16], &[2; 32]));
        assert_ne!(l, listener_id(&[1; 16], &[9; 32]));
        let s = selector(&[4; 16], &[1; 16], &[2; 16], &[3; 32]);
        assert_ne!(
            s,
            selector(&[9; 16], &[1; 16], &[2; 16], &[3; 32]),
            "circuit"
        );
        assert_ne!(s, selector(&[4; 16], &[9; 16], &[2; 16], &[3; 32]), "nonce");
        assert_ne!(s, selector(&[4; 16], &[1; 16], &[9; 16], &[3; 32]), "host");
        assert_ne!(
            s,
            selector(&[4; 16], &[1; 16], &[2; 16], &[9; 32]),
            "device"
        );
    }
}
