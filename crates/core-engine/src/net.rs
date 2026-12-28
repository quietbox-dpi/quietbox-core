//! Outgoing sockets, optionally tied to one network interface so that another app's VPN does not
//! route them back into the local proxy.
use crate::proto;
use std::{io, net::{IpAddr, SocketAddr}, num::NonZeroU32, sync::RwLock};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// Name and index of a network interface.
pub type Interface = (String, NonZeroU32);

static INTERFACE: RwLock<Option<Interface>> = RwLock::new(None);

/// Used by every socket opened from now on. A DoH `Server` keeps the interface it was created with.
pub fn set_interface(interface: Option<Interface>) {
    *INTERFACE.write().unwrap() = interface;
}

pub fn interface() -> Option<Interface> {
    INTERFACE.read().unwrap().clone()
}

/// Ties `socket` to the interface, if one is set, before it connects to `addr`.
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "linux", target_os = "android"))]
pub fn bind(socket: &impl std::os::fd::AsFd, addr: SocketAddr) -> io::Result<()> {
    let Some((_, index)) = interface().filter(|_| !addr.ip().is_loopback()) else { return Ok(()) };
    let socket = socket2::SockRef::from(socket);
    if addr.is_ipv6() { socket.bind_device_by_index_v6(Some(index)) } else { socket.bind_device_by_index_v4(Some(index)) }
}

#[cfg(not(any(target_os = "ios", target_os = "macos", target_os = "linux", target_os = "android")))]
pub fn bind<T>(_socket: &T, _addr: SocketAddr) -> io::Result<()> {
    if interface().is_some() { Err(io::ErrorKind::Unsupported.into()) } else { Ok(()) }
}

pub async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv6() { TcpSocket::new_v6() } else { TcpSocket::new_v4() }?;
    bind(&socket, addr)?;
    socket.connect(addr).await
}

/// How many decoys go before the first datagram of a flow.
pub const DECOYS: usize = 6;

/// Servers that an app talks to over UDP, and a question they answer without a login.
pub struct UdpCheck {
    pub site: &'static str,
    pub servers: &'static [([u8; 4], u16)],
    pub request: &'static [u8],
    /// What an answer starts with.
    pub answer: &'static [u8],
}

/// Whether `ip` is on the internet. Anything nearer would receive the decoys.
// shortcut: IPv4 only, tokio cannot set the IPv6 hop limit; use socket2 once games need it
pub fn is_remote(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else { return false };
    let shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64; // carrier NAT
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified() || shared)
}

/// zapret's default junk to send before `data`: a short header packet for QUIC, zeros for the rest.
pub fn decoy(data: &[u8]) -> Vec<u8> {
    let quic = proto::is_quic_initial(data);
    let mut decoy = vec![0; if quic { 620 } else { 64 }];
    decoy[0] = if quic { 0x40 } else { 0 };
    decoy
}

/// Sends junk that expires on the way: DPI judges the flow by it and the server never sees it. After an error the
/// socket may be left with the low TTL.
pub async fn send_decoys(s: &UdpSocket, to: SocketAddr, data: &[u8], ttl: u8) -> io::Result<()> {
    let (normal, decoy) = (s.ttl()?, decoy(data));
    s.set_ttl(ttl.max(1).into())?; // 0 is an error
    for _ in 0..DECOYS {
        let _ = s.send_to(&decoy, to).await;
    }
    s.set_ttl(normal)
}

#[cfg(test)]
mod udp_tests {
    use super::*;

    #[tokio::test]
    async fn decoys_come_first_and_leave_the_ttl_alone() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (to, ttl) = (server.local_addr().unwrap(), s.ttl().unwrap());
        send_decoys(&s, to, b"real", 0).await.unwrap();
        assert_eq!(s.ttl().unwrap(), ttl);
        s.send_to(b"real", to).await.unwrap();
        let mut buf = [0; 100];
        for _ in 0..DECOYS {
            assert_eq!(server.recv(&mut buf).await.unwrap(), 64);
        }
        assert_eq!(server.recv(&mut buf).await.unwrap(), 4);

        assert!(["128.116.1.1", "100.128.0.1"].iter().all(|ip| is_remote(ip.parse().unwrap())));
        assert!(!["192.168.1.1", "100.64.0.1", "127.0.0.1", "224.0.0.251", "::1"].iter().any(|ip| is_remote(ip.parse().unwrap())));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binds_all_but_loopback() {
        set_interface(Some(("lo".into(), NonZeroU32::MIN)));
        let device = |addr: &str| {
            let s = TcpSocket::new_v4().unwrap();
            bind(&s, addr.parse().unwrap()).unwrap();
            socket2::SockRef::from(&s).device().unwrap()
        };
        assert_eq!(device("192.0.2.1:443").as_deref(), Some(&b"lo"[..]));
        assert_eq!(device("127.0.0.1:443"), None);
        set_interface(None);
        assert_eq!(device("192.0.2.1:443"), None);
    }
}
