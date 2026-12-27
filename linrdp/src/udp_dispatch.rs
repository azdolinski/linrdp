//! One UDP port for every connection: the supervisor's half of RDP-UDP.
//!
//! [MS-RDPEUDP] 2.1: "All of the RDP traffic over UDP is handled by this
//! single port on the terminal server." Each RDP connection is served by a
//! worker process of its own, so the port cannot belong to any of them: the
//! supervisor binds it once per listener and hands every client's datagrams
//! to the worker serving that client.
//!
//! That is the Connection Store of [MS-RDPEMT] 3.2.1: the server keeps the
//! outstanding multitransport requests and "hands off the incoming
//! multitransport connection to the main RDP connection that requested it".
//! A worker registers the cookieHash of its request when it starts; a client's
//! SYN carries that hash ([MS-RDPEUDP] 3.1.5.1.1), so its first datagram
//! already names the worker, and every later one from the same address follows
//! it. Workers answer through a duplicate of the same socket, so the client
//! hears back from the port it wrote to.
//!
//! Workers used to bind the port themselves. mstsc opens two short probe
//! connections before the real one, each with a worker of its own, and
//! whichever worker bound first held the port: the real connection's worker
//! failed to bind, its client was offered a tunnel nobody would accept, and
//! answered E_ABORT. With several clients at once only one could ever have
//! UDP.
//!
//! Workers outlive the supervisor: a restart of the service leaves the running
//! connections alone. A worker learns of it from its channel ending, closes the
//! shared socket, and if it has a tunnel carries it on through a socket of its
//! own, bound to the same port and connected to its client (see `udp`). Linux
//! prefers a connected socket for its peer's datagrams, so the next
//! supervisor's socket on that port gets everybody else's.

use core::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::collections::HashMap;
use std::io;
use std::os::unix::net::UnixDatagram;

/// The descriptor numbers a worker finds its UDP channel and the shared
/// socket on (the TCP connection is on 3).
pub(crate) const CHANNEL_FD: i32 = 4;
pub(crate) const SOCKET_FD: i32 = 5;

/// Worker to supervisor: "datagrams whose SYN carries this cookieHash are
/// mine".
const REGISTER: u8 = b'R';
/// Supervisor to worker: one datagram and the client it came from.
const DATAGRAM: u8 = b'D';
const ADDR_LEN: usize = 1 + 16 + 2;

pub(crate) fn encode_register(cookie_hash: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(33);
    message.push(REGISTER);
    message.extend_from_slice(cookie_hash);
    message
}

fn decode_register(message: &[u8]) -> Option<[u8; 32]> {
    match message.split_first() {
        Some((&REGISTER, hash)) => hash.try_into().ok(),
        _ => None,
    }
}

pub(crate) fn encode_datagram(peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(1 + ADDR_LEN + payload.len());
    message.push(DATAGRAM);
    match peer.ip() {
        IpAddr::V4(ip) => {
            message.push(4);
            message.extend_from_slice(&ip.to_ipv6_mapped().octets());
        }
        IpAddr::V6(ip) => {
            message.push(6);
            message.extend_from_slice(&ip.octets());
        }
    }
    message.extend_from_slice(&peer.port().to_be_bytes());
    message.extend_from_slice(payload);
    message
}

pub(crate) fn decode_datagram(message: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&DATAGRAM, rest) = message.split_first()? else {
        return None;
    };
    if rest.len() < ADDR_LEN {
        return None;
    }
    let (addr, payload) = rest.split_at(ADDR_LEN);
    let octets: [u8; 16] = addr[1..17].try_into().ok()?;
    let v6 = Ipv6Addr::from(octets);
    let ip = match addr[0] {
        4 => IpAddr::V4(v6.to_ipv4_mapped()?),
        6 => IpAddr::V6(v6),
        _ => return None,
    };
    let port = u16::from_be_bytes([addr[17], addr[18]]);
    Some((SocketAddr::new(ip, port), payload))
}

/// Which worker a datagram belongs to.
#[derive(Debug, Default)]
pub(crate) struct Store {
    /// cookieHash → (worker pid, listener index).
    requests: HashMap<[u8; 32], (i32, usize)>,
    /// (listener index, client address) → worker pid, learned from the SYN.
    clients: HashMap<(usize, SocketAddr), i32>,
}

impl Store {
    pub(crate) fn register(&mut self, pid: i32, listener: usize, cookie_hash: [u8; 32]) {
        self.requests.insert(cookie_hash, (pid, listener));
    }

    /// The worker a datagram from `peer` on `listener` goes to.
    ///
    /// A client already known goes to its worker. Otherwise only a SYN whose
    /// cookieHash a worker of this listener registered starts a route;
    /// anything else, from anyone, is not ours to deliver.
    ///
    /// The request entry itself STAYS until the worker exits: per
    /// [MS-RDPEMT] 3.2.1 the store is only cleared once the connection is
    /// handed off by its Tunnel Create Request — a handshake that failed
    /// after the SYN (lost SYN+ACK retransmissions, TLS, accept timeout)
    /// leaves the client retrying from a NEW source port, and removing
    /// the entry on first sight dropped that retry on the floor.
    pub(crate) fn route(
        &mut self,
        listener: usize,
        peer: SocketAddr,
        syn_cookie_hash: impl FnOnce() -> Option<[u8; 32]>,
    ) -> Option<i32> {
        if let Some(pid) = self.clients.get(&(listener, peer)) {
            return Some(*pid);
        }
        let hash = syn_cookie_hash()?;
        let (pid, registered_on) = *self.requests.get(&hash)?;
        if registered_on != listener {
            return None;
        }
        self.clients.insert((listener, peer), pid);
        Some(pid)
    }

    /// Forget a worker that exited: its request and its clients.
    pub(crate) fn remove(&mut self, pid: i32) {
        self.requests.retain(|_, (owner, _)| *owner != pid);
        self.clients.retain(|_, owner| *owner != pid);
    }
}

/// The supervisor's end of the UDP dispatch: the store and each worker's
/// channel.
#[derive(Debug, Default)]
pub(crate) struct Dispatch {
    store: Store,
    /// pid → (channel, listener index).
    channels: HashMap<i32, (UnixDatagram, usize)>,
}

/// Bind the RDP-UDP port `bind` names, sharing it with the workers of an
/// earlier supervisor that still serve their clients on it. `SO_REUSEPORT`
/// admits only sockets of the same user, all of which set it.
pub(crate) fn bind_shared(bind: &str) -> io::Result<std::net::UdpSocket> {
    use std::net::ToSocketAddrs as _;

    let mut failure = io::Error::new(io::ErrorKind::InvalidInput, "no address to bind");
    for address in bind.to_socket_addrs()? {
        match reuseport_socket(address, None) {
            Ok(socket) => return Ok(socket),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

/// A socket of a worker's own on the port of `shared`, for `peer` alone.
pub(crate) fn own_socket(shared: &tokio::net::UdpSocket, peer: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let address = shared.local_addr()?;
    let only_v6 = match address {
        SocketAddr::V4(_) => None,
        SocketAddr::V6(_) => Some(socket2::SockRef::from(shared).only_v6()?),
    };
    let socket = reuseport_socket(address, only_v6)?;
    socket.connect(peer)?;
    Ok(socket)
}

fn reuseport_socket(address: SocketAddr, only_v6: Option<bool>) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(only_v6) = only_v6 {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

impl Dispatch {
    /// A channel for a worker about to be forked for `listener`: the
    /// supervisor's end and the worker's.
    ///
    /// SOCK_SEQPACKET, not SOCK_DGRAM: both keep message boundaries, but only
    /// a connection-oriented pair tells one end that the other is gone. On a
    /// datagram pair a worker waited for ever for a supervisor that had been
    /// restarted, and its client's session froze.
    pub(crate) fn channel_pair() -> io::Result<(UnixDatagram, UnixDatagram)> {
        let (ours, theirs) = socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::SEQPACKET, None)?;
        let (ours, theirs) = (
            UnixDatagram::from(std::os::fd::OwnedFd::from(ours)),
            UnixDatagram::from(std::os::fd::OwnedFd::from(theirs)),
        );
        ours.set_nonblocking(true)?;
        Ok((ours, theirs))
    }

    pub(crate) fn add_worker(&mut self, pid: i32, listener: usize, channel: UnixDatagram) {
        self.channels.insert(pid, (channel, listener));
    }

    pub(crate) fn remove_worker(&mut self, pid: i32) {
        self.channels.remove(&pid);
        self.store.remove(pid);
    }

    /// The channels to poll, with the pid each belongs to.
    pub(crate) fn channels(&self) -> impl Iterator<Item = (i32, &UnixDatagram)> {
        self.channels.iter().map(|(pid, (channel, _))| (*pid, channel))
    }

    /// Read what a worker sent: its registration, or that it is done with UDP.
    pub(crate) fn read_channel(&mut self, pid: i32) {
        let Some((channel, listener)) = self.channels.get(&pid) else {
            return;
        };
        let listener = *listener;
        let mut buf = [0u8; 64];
        loop {
            match channel.recv(&mut buf) {
                // The worker closed its end; it may well live on without a
                // tunnel. A closed channel stays readable, so it has to leave
                // the poll set.
                Ok(0) => break,
                Ok(len) => match decode_register(&buf[..len]) {
                    Some(hash) => {
                        tracing::debug!(pid, listener, "RDP-UDP: worker registered its multitransport request");
                        self.store.register(pid, listener, hash);
                    }
                    None => tracing::debug!(pid, len, "RDP-UDP: unrecognised message from a worker"),
                },
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    tracing::debug!(pid, %error, "RDP-UDP: worker channel failed");
                    break;
                }
            }
        }
        self.remove_worker(pid);
    }

    /// Take every datagram waiting on `socket` (listener `listener`) and hand
    /// each to its worker.
    pub(crate) fn read_socket(&mut self, listener: usize, socket: &std::net::UdpSocket) {
        let mut buf = vec![0u8; 9000];
        loop {
            let (len, peer) = match socket.recv_from(&mut buf) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // ICMP port-unreachable from a client that went away surfaces
                // here on Linux; it concerns one peer, not the socket.
                Err(error) => {
                    tracing::debug!(%error, "RDP-UDP: receive failed");
                    continue;
                }
            };
            let datagram = &buf[..len];
            let Some(pid) = self
                .store
                .route(listener, peer, || ironrdp_rdpeudp_tokio::syn_cookie_hash(datagram))
            else {
                tracing::debug!(%peer, len, "RDP-UDP: datagram for no connection; dropped");
                continue;
            };
            let Some((channel, _)) = self.channels.get(&pid) else {
                continue;
            };
            // A worker that cannot keep up loses the datagram, as a full
            // socket buffer would: RDP-UDP retransmits.
            if let Err(error) = channel.send(&encode_datagram(peer, datagram)) {
                tracing::trace!(pid, %error, "RDP-UDP: worker channel full or gone; datagram dropped");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn datagrams_carry_their_client_address() {
        for peer in [addr("192.168.1.1:50523"), addr("[2001:db8::7]:61000")] {
            let message = encode_datagram(peer, b"payload");
            assert_eq!(decode_datagram(&message), Some((peer, &b"payload"[..])));
        }
        assert_eq!(decode_datagram(&encode_register(&[1; 32])), None);
        assert_eq!(decode_register(&encode_register(&[1; 32])), Some([1; 32]));
    }

    /// MS-RDPEMT 3.2.1: a client's first datagram, a SYN carrying the
    /// cookieHash of a request, goes to the worker that registered it, and
    /// everything later from that client follows it; several connections
    /// share the port.
    #[test]
    fn each_client_reaches_the_worker_whose_request_it_answers() {
        let mut store = Store::default();
        store.register(100, 0, [1; 32]);
        store.register(200, 0, [2; 32]);
        let (a, b) = (addr("192.168.1.1:50000"), addr("192.168.1.2:50000"));

        assert_eq!(store.route(0, b, || Some([2; 32])), Some(200));
        assert_eq!(store.route(0, a, || Some([1; 32])), Some(100));
        assert_eq!(store.route(0, a, || None), Some(100), "later datagrams follow the SYN");
        assert_eq!(store.route(0, b, || None), Some(200));

        let c = addr("192.168.1.3:50000");
        // MS-RDPEMT 3.2.1: the store entry lives until the Tunnel Create
        // Request hands the connection off — a client whose handshake failed
        // after the SYN retries from a NEW source port and must still reach
        // the worker whose request it answers. (Removing the entry on first
        // sight dropped that retry on the floor.)
        assert_eq!(
            store.route(0, c, || Some([1; 32])),
            Some(100),
            "a retry from a new port still reaches the same worker"
        );
    }

    /// A worker that exits gives up its request and its clients; a SYN nobody
    /// registered, or one for another listener, reaches no one.
    #[test]
    fn unknown_and_departed_clients_reach_no_one() {
        let mut store = Store::default();
        store.register(100, 0, [1; 32]);
        let a = addr("192.168.1.1:50000");

        assert_eq!(store.route(0, a, || None), None, "not a SYN");
        assert_eq!(store.route(0, a, || Some([9; 32])), None, "nobody's request");
        assert_eq!(store.route(1, a, || Some([1; 32])), None, "another listener's port");

        assert_eq!(store.route(0, a, || Some([1; 32])), Some(100));
        store.remove(100);
        assert_eq!(store.route(0, a, || None), None);
        assert_eq!(store.route(0, a, || Some([1; 32])), None);
    }
}
