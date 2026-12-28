//! A decoy that only the DPI sees, sent on an ordinary socket.
//!
//! `sendfile` makes the kernel send straight from the pages of a file, and keep them until the server
//! confirms them. The decoy expires on the way, and the file holds the real data by the time the kernel
//! resends it. On network cards without scatter-gather the kernel copies the pages instead, so the
//! server gets the decoy and the connection fails.
use crate::stream::{set_ttl, ttl};
use rustix::fs::{MemfdFlags, memfd_create, sendfile};
use std::{fs::File, io, os::unix::fs::FileExt, time::Duration};
use tokio::net::TcpStream;

/// Enough for the network card to read the decoy, and less than the 200 ms after which Linux resends.
const SWAP_DELAY: Duration = Duration::from_millis(20);

/// Sends `decoy` with the TTL `low`, then has the kernel resend it as `real`, which has the same length.
pub async fn send(s: &TcpStream, decoy: &[u8], real: &[u8], low: u32) -> io::Result<()> {
    let file = File::from(memfd_create("decoy", MemfdFlags::CLOEXEC)?);
    file.write_all_at(decoy, 0)?;
    let normal = ttl(s)?;
    set_ttl(s, low)?;
    let mut sent = 0;
    while sent < decoy.len() as u64 {
        let left = decoy.len() - sent as usize;
        if sendfile(s, &file, Some(&mut sent), left)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    tokio::time::sleep(SWAP_DELAY).await;
    file.write_all_at(real, 0)?;
    // Not before the swap: the kernel may already resend on a fast connection.
    set_ttl(s, normal)
}
