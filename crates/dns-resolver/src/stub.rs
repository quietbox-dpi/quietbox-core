use crate::{Server, invalid};
use hickory_proto::op::{Message, ResponseCode};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

const MAX_IN_FLIGHT: usize = 256;

/// A DNS server on a local address that forwards everything to one upstream.
pub struct Stub {
    udp: Arc<UdpSocket>,
    tcp: TcpListener,
    upstream: Arc<Server>,
}

impl Stub {
    pub async fn bind(addr: SocketAddr, upstream: Arc<Server>) -> io::Result<Self> {
        let udp = Arc::new(UdpSocket::bind(addr).await?);
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        Ok(Stub { udp, tcp, upstream })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// Runs until dropped.
    pub async fn run(self) {
        let limit = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let mut tasks = JoinSet::new();
        let mut buf = vec![0; 0xFFFF];
        loop {
            let permit = limit.clone().acquire_owned().await.expect("never closed");
            let up = self.upstream.clone();
            tokio::select! {
                r = self.udp.recv_from(&mut buf) => if let Ok((n, peer)) = r {
                    let (query, udp) = (buf[..n].to_vec(), self.udp.clone());
                    tasks.spawn(async move {
                        if let Some(a) = answer(&up, &query, true).await {
                            let _ = udp.send_to(&a, peer).await;
                        }
                        drop(permit);
                    });
                },
                r = self.tcp.accept() => match r {
                    Ok((c, _)) => {
                        tasks.spawn(async move { let _ = serve_tcp(c, &up).await; drop(permit); });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
                Some(_) = tasks.join_next() => {}
            }
        }
    }
}

async fn serve_tcp(mut c: TcpStream, up: &Server) -> io::Result<()> {
    loop {
        let query = timeout(Duration::from_secs(10), async {
            let mut q = vec![0; c.read_u16().await? as usize];
            c.read_exact(&mut q).await.map(|_| q)
        })
        .await??;
        let a = answer(up, &query, false).await.ok_or_else(|| invalid("bad query"))?;
        c.write_all(&[&(a.len() as u16).to_be_bytes(), &a[..]].concat()).await?;
    }
}

/// `None` for garbage, which gets no answer.
async fn answer(up: &Server, query: &[u8], udp: bool) -> Option<Vec<u8>> {
    let q = Message::from_vec(query).ok()?;
    match up.exchange(query).await {
        Ok(a) if udp && a.len() > q.max_payload() as usize => Message::from_vec(&a).ok()?.truncate().to_vec().ok(),
        Ok(a) => Some(a),
        Err(_) => {
            let mut m = Message::error_msg(q.metadata.id, q.metadata.op_code, ResponseCode::ServFail);
            m.metadata.recursion_desired = q.metadata.recursion_desired;
            m.add_queries(q.queries);
            m.to_vec().ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::MessageType, rr::{RData, Record, rdata::A}};

    /// Answers every A query with `n` addresses, or nothing for n = 0.
    async fn upstream(n: u8) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let reply = move |q: &[u8]| {
            let mut m = Message::from_vec(q).unwrap();
            m.metadata.message_type = MessageType::Response;
            let name = m.queries[0].name.clone();
            m.add_answers((0..n).map(|i| Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, i)))));
            m.to_vec().unwrap()
        };
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            loop {
                tokio::select! {
                    r = udp.recv_from(&mut buf) => {
                        let (len, peer) = r.unwrap();
                        if n > 0 { udp.send_to(&reply(&buf[..len]), peer).await.unwrap(); }
                    }
                    c = tcp.accept() => {
                        let mut c = c.unwrap().0;
                        let mut q = vec![0; c.read_u16().await.unwrap() as usize];
                        c.read_exact(&mut q).await.unwrap();
                        let a = reply(&q);
                        c.write_all(&[&(a.len() as u16).to_be_bytes(), &a[..]].concat()).await.unwrap();
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn forwards_and_truncates() {
        for n in [2, 100] {
            let up: Server = upstream(n).await.to_string().parse().unwrap();
            let stub = Stub::bind("127.0.0.1:0".parse().unwrap(), Arc::new(up)).await.unwrap();
            let me: Server = stub.local_addr().unwrap().to_string().parse().unwrap();
            let task = tokio::spawn(stub.run());
            // 100 addresses do not fit in 512 bytes, so this also covers the TCP retry
            let ips = me.lookup("example.com").await.unwrap();
            assert_eq!(ips.iter().collect::<std::collections::HashSet<_>>().len(), n as usize);
            task.abort();
        }
    }

    #[tokio::test]
    async fn dead_upstream_gives_servfail() {
        let up: Server = upstream(0).await.to_string().parse().unwrap();
        let mut q = Message::query();
        q.add_query(hickory_proto::op::Query::query("example.com.".parse().unwrap(), hickory_proto::rr::RecordType::A));
        let a = answer(&up, &q.to_vec().unwrap(), true).await.unwrap();
        assert_eq!(Message::from_vec(&a).unwrap().metadata.response_code, ResponseCode::ServFail);
        assert!(answer(&up, b"garbage", true).await.is_none());
    }
}
