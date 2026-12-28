//! Not a unit test, because imitating an expired packet takes unsafe code.
#![cfg(target_os = "linux")]
use core_engine::{config::Profile, stream};
use std::os::fd::AsRawFd;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// What a server reads that ignores packets with a TTL below `min_ttl`, as if they had expired.
async fn deliver(strategy: &str, message: &str, min_ttl: libc::c_int) -> String {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    // SAFETY: passes a pointer to an int together with its size.
    let r = unsafe { libc::setsockopt(server.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MINTTL, (&raw const min_ttl).cast(), 4) };
    assert_eq!(r, 0);
    let addr = server.local_addr().unwrap();
    // Reads at once: over loopback it gets the sender's own pages, which change after the decoy.
    let got = tokio::spawn(async move {
        let mut got = String::new();
        server.accept().await.unwrap().0.read_to_string(&mut got).await.unwrap();
        got
    });
    let profile = Profile { name: String::new(), strategy: strategy.parse().unwrap(), domains: vec![] };
    let mut c = TcpStream::connect(addr).await.unwrap();
    stream::send_first(&c, message.into(), &profile).await.unwrap();
    c.shutdown().await.unwrap();
    got.await.unwrap()
}

#[tokio::test]
async fn only_the_real_message_outlives_the_ttl() {
    // longer than a page
    let message = format!("GET / HTTP/1.1\r\nHost: discord.com\r\nCookie: {}\r\n\r\n", "x".repeat(6000));
    for s in ["--fake-ttl=5", "--split-pos=midsld --fake-ttl=5", "--split-pos=-9 --fake-ttl=5"] {
        assert!(deliver(s, &message, 6).await == message, "{s}");
    }
    // within the TTL, the server gets the decoy
    let decoy = deliver("--fake-ttl=5", &message, 5).await;
    assert_eq!(decoy.len(), message.len());
    assert!(!decoy.contains("discord.com") && decoy.contains(".") && decoy.starts_with("GET / HTTP/1.1\r\nHost: "));
}
