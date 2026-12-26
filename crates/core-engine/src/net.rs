//! Outgoing sockets, optionally tied to one network interface so that another app's VPN does not
//! route them back into the local proxy.
use std::{io, net::SocketAddr, num::NonZeroU32, sync::RwLock};
use tokio::net::{TcpSocket, TcpStream};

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
