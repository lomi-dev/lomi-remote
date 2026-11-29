//! Synchronous WSS bytes only. No reconnect, discovery, RPC or authority minting.
use crate::{BudgetStop, Error, Result, budget, resolver};
use lomi_remote_protocol::ipc::LocalRelayEndpoint;
use std::{
    fmt,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket, protocol::WebSocketConfig};

const QUANTUM: Duration = Duration::from_millis(10);
type TlsSocket = rustls::StreamOwned<rustls::ClientConnection, RelaySocket>;
type Socket = WebSocket<TlsSocket>;
/// The relay link's frame limit (`lomi_remote_core::frame::MAX_FRAME_BYTES`, relay `maxPayloadLength`).
const LINK_FRAME_LEN: usize = lomi_remote_core::frame::MAX_FRAME_BYTES;

/// Uses only the independently committed canonical relay endpoint. TLS always
/// verifies the normal WebPKI chain, time and endpoint hostname, with SNI.
/// Debug and errors contain no endpoint, ticket, headers or application bytes.
pub struct RelayTransport {
    endpoint: LocalRelayEndpoint,
    tls: Arc<rustls::ClientConfig>,
}
impl fmt::Debug for RelayTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayTransport")
    }
}
impl RelayTransport {
    pub fn new(endpoint: LocalRelayEndpoint) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[cfg(debug_assertions)]
        for der in super::dev_ca::extra_roots()?.unwrap_or_default() {
            roots.add(der).map_err(|_| Error::InvalidConfig)?;
        }
        Self::with_roots(endpoint, roots)
    }
    fn with_roots(endpoint: LocalRelayEndpoint, roots: rustls::RootCertStore) -> Result<Self> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidConfig)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            endpoint,
            tls: Arc::new(tls),
        })
    }

    /// DNS, one TCP attempt, verified TLS and the WebSocket upgrade for `url`,
    /// all inside the state bound.
    fn open(&self, url: &str, state: &Arc<budget::State>) -> Result<Socket> {
        let uri: tungstenite::http::Uri = url.parse().map_err(|_| Error::InvalidConfig)?;
        let host = uri.host().ok_or(Error::InvalidConfig)?;
        let port = uri.port_u16().unwrap_or(443);
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| Error::InvalidConfig)?;
        let addresses = resolver::relay_addresses(host, port, state)?;
        // Exactly one TCP attempt. No hidden fallback/reconnect/replay.
        let address = addresses.into_iter().next().ok_or(Error::Network)?;
        let tcp = budget::connect_socket(address, state, state.deadline())
            .map_err(crate::network_error)?;
        tcp.set_nodelay(true).map_err(|_| Error::Network)?;
        let connection = rustls::ClientConnection::new(self.tls.clone(), server_name)
            .map_err(|_| Error::InvalidConfig)?;
        let stream = rustls::StreamOwned::new(
            connection,
            RelaySocket {
                tcp,
                state: Some(state.clone()),
                polling: false,
            },
        );
        // client_with_config uses this exact verified TLS stream, never its
        // own DNS/connect/TLS/redirect convenience path. All handshake errors
        // are immediately collapsed; no response headers/body escape.
        let (socket, _) =
            tungstenite::client::client_with_config(url, stream, Some(config(LINK_FRAME_LEN)))
                .map_err(|error| match error {
                    tungstenite::HandshakeError::Failure(error) => ws_error(error),
                    tungstenite::HandshakeError::Interrupted(_) => Error::Network,
                })?;
        Ok(socket)
    }

    /// Opens the Remote 1.0 uplink socket: verified TLS and upgrade on the
    /// `/relay` path of the configured relay host. Every message is a binary
    /// link frame. One TCP attempt; the uplink thread owns retry and backoff.
    pub fn connect_link(
        &self,
        original_deadline: Instant,
        check: &(dyn Fn() -> std::result::Result<(), BudgetStop> + Sync),
    ) -> Result<RelayConnection> {
        let url = self.endpoint.as_str().to_owned();
        budget::run(original_deadline, check, |state| {
            state.check()?;
            let mut socket = self.open(&url, &state)?;
            // Link frames (a tunnel DATA frame carries one Noise message) go up to the relay's
            // 65535-byte frame limit.
            socket.set_config(|c| {
                c.max_message_size = Some(LINK_FRAME_LEN);
                c.max_frame_size = Some(LINK_FRAME_LEN);
                c.max_write_buffer_size = 2 * LINK_FRAME_LEN + 512;
            });
            state.check()?;
            socket.get_mut().sock.state = None;
            Ok(RelayConnection {
                socket: Some(socket),
                limit: LINK_FRAME_LEN,
            })
        })
    }
}
fn config(limit: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(1024)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * LINK_FRAME_LEN + 512)
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit))
}

/// An admitted socket carries no owner proof and retains no borrowed Operation,
/// callback or HTTP budget. Every binary operation needs its own original bound.
/// Any failure (including cancellation, malformed input or uncertain write)
/// consumes/closes this connection. No queued application bytes are resent.
pub struct RelayConnection {
    socket: Option<Socket>,
    /// Largest binary message either way.
    limit: usize,
}
enum Polled {
    Frame(Vec<u8>),
    Pending,
}
impl fmt::Debug for RelayConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelayConnection")
    }
}
impl RelayConnection {
    pub fn is_closed(&self) -> bool {
        self.socket.is_none()
    }
    /// Descriptor of the underlying TCP stream, only for a readiness wait
    /// (poll). Never read, write or close through it.
    #[cfg(unix)]
    pub fn wait_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.socket
            .as_ref()
            .map(|socket| socket.get_ref().get_ref().tcp.as_raw_fd())
    }
    /// Immediate local shutdown. Never waits for a peer close handshake.
    pub fn close(&mut self) {
        self.socket.take();
    }

    pub fn send_binary(
        &mut self,
        ciphertext: &[u8],
        original_deadline: Instant,
        check: &(dyn Fn() -> std::result::Result<(), BudgetStop> + Sync),
    ) -> Result<()> {
        if ciphertext.is_empty() || ciphertext.len() > self.limit {
            self.close();
            return Err(Error::Request);
        }
        self.operation(original_deadline, check, |socket, state| {
            state.check()?;
            // send queues exactly once and flushes. Any partial/unknown failure
            // drops the entire socket instead of retrying a Message or flush.
            socket
                .send(Message::Binary(ciphertext.to_vec().into()))
                .map_err(ws_error)?;
            state.check()?;
            Ok(())
        })
    }
    /// Cooperatively inspect at most one incoming WebSocket message. WouldBlock
    /// preserves the same rustls and tungstenite parser, including partial TLS
    /// records and fragmented WebSocket messages. Only real budget expiry closes.
    pub fn poll_binary(
        &mut self,
        original_deadline: Instant,
        check: &(dyn Fn() -> std::result::Result<(), BudgetStop> + Sync),
    ) -> Result<std::task::Poll<Vec<u8>>> {
        let limit = self.limit;
        let polled = self.operation(original_deadline, check, |socket, state| {
            state.check()?;
            socket.get_mut().sock.polling = true;
            let read = socket.read();
            socket.get_mut().sock.polling = false;
            state.check()?;
            match read {
                Ok(Message::Binary(bytes)) if !bytes.is_empty() && bytes.len() <= limit => {
                    Ok(Polled::Frame(bytes.to_vec()))
                }
                Ok(Message::Ping(_)) => {
                    // A pong flush is a write: uncertainty is terminal.
                    socket.flush().map_err(ws_error)?;
                    state.check()?;
                    Ok(Polled::Pending)
                }
                Ok(Message::Pong(_)) => Ok(Polled::Pending),
                Err(tungstenite::Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                    Ok(Polled::Pending)
                }
                Err(error) => Err(ws_error(error)),
                _ => Err(Error::InvalidResponse),
            }
        })?;
        Ok(match polled {
            Polled::Frame(bytes) => std::task::Poll::Ready(bytes),
            Polled::Pending => std::task::Poll::Pending,
        })
    }
    fn operation<T>(
        &mut self,
        deadline: Instant,
        check: &budget::Check<'_>,
        perform: impl FnOnce(&mut Socket, &budget::State) -> Result<T>,
    ) -> Result<T> {
        // Taken before all checks: error/unwind can never leave a replayable
        // tungstenite write buffer or a socket with a borrowed budget behind.
        let mut socket = self.socket.take().ok_or(Error::RelayClosed)?;
        let result = budget::run(deadline, check, |state| {
            socket.get_mut().sock.state = Some(state.clone());
            perform(&mut socket, &state)
        });
        if result.is_ok() {
            socket.get_mut().sock.state = None;
            self.socket = Some(socket);
        }
        result
    }
}

fn ws_error(error: tungstenite::Error) -> Error {
    match error {
        tungstenite::Error::Http(response) if response.status().is_redirection() => Error::Redirect,
        tungstenite::Error::Http(_) => Error::HttpStatus,
        tungstenite::Error::Capacity(_) => Error::ResponseTooLarge,
        tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
            Error::RelayClosed
        }
        tungstenite::Error::Io(error)
            if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Error::Timeout
        }
        tungstenite::Error::Io(_) | tungstenite::Error::Tls(_) => Error::Network,
        _ => Error::InvalidResponse,
    }
}
struct RelaySocket {
    tcp: TcpStream,
    state: Option<Arc<budget::State>>,
    polling: bool,
}

impl RelaySocket {
    fn write_tcp(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.tcp.write(bytes)
    }
    fn current(&self) -> io::Result<&budget::State> {
        let state = self
            .state
            .as_deref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        state
            .check()
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        Ok(state)
    }
    fn pause(&self, write: bool) -> io::Result<()> {
        let remaining = self
            .current()?
            .check()
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        budget::wait_ready(&self.tcp, write, QUANTUM.min(remaining));
        self.current()?;
        Ok(())
    }
}
impl Read for RelaySocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            self.current()?;
            match self.tcp.read(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && self.polling => {
                    return Err(error);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.pause(false)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => {
                    self.current()?;
                    return result;
                }
            }
        }
    }
}
impl Write for RelaySocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.current()?;
            match self.write_tcp(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.pause(true)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => {
                    self.current()?;
                    return result;
                }
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.current()?;
        Ok(())
    }
}
impl Drop for RelaySocket {
    fn drop(&mut self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Error, Instant, LINK_FRAME_LEN, RelayConnection};

    #[test]
    fn a_link_takes_frames_up_to_the_relay_limit() {
        let send = |n: usize| {
            let mut c = RelayConnection {
                socket: None,
                limit: LINK_FRAME_LEN,
            };
            c.send_binary(
                &vec![1; n],
                Instant::now() + Duration::from_secs(1),
                &|| Ok(()),
            )
        };
        // In bounds the size check passes (and the absent socket answers); past it the request fails.
        assert!(matches!(send(20_000), Err(Error::RelayClosed)));
        assert!(matches!(send(LINK_FRAME_LEN), Err(Error::RelayClosed)));
        assert!(matches!(send(LINK_FRAME_LEN + 1), Err(Error::Request)));
    }

    #[test]
    fn loopback_relay_endpoints_with_explicit_ports_are_canonical() {
        for host in ["localhost", "127.0.0.1"] {
            let endpoint = format!("wss://{host}:8445/relay");
            assert!(super::LocalRelayEndpoint::try_from(endpoint).is_ok());
        }
    }

    #[test]
    fn a_stored_pre_rename_endpoint_reads_as_the_unversioned_one() {
        let old = super::LocalRelayEndpoint::try_from("wss://127.0.0.1:8445/v2/relay".to_owned());
        assert_eq!(old.unwrap().as_str(), "wss://127.0.0.1:8445/relay");
        assert!(super::LocalRelayEndpoint::try_from("wss://127.0.0.1:8445/v1/relay".to_owned()).is_err());
    }
}
