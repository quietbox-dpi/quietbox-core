//! Desync for ordinary sockets: how to cut the first message of a connection.
use crate::{
    proto::{self, L7},
    strategy::StreamStrategy,
};

pub struct Plan {
    pub data: Vec<u8>,
    /// Sorted offsets in `data` where a new write starts.
    pub cuts: Vec<usize>,
}

pub fn plan(s: &StreamStrategy, mut data: Vec<u8>) -> Plan {
    let l7 = proto::detect(&data);
    let mut cuts = proto::resolve_all(&s.cuts, &data, l7);
    let record = proto::tls_record_len(&data);
    if l7 == L7::Tls && record <= data.len() {
        // split the record in two; both parts must be non-empty
        if let Some(at) = s.tlsrec.and_then(|p| proto::resolve(&p, &data, l7)).filter(|a| (6..record).contains(a)) {
            let header = [data[0], data[1], data[2]];
            let (a, b) = ((at - 5) as u16, (record - at) as u16);
            data[3..5].copy_from_slice(&a.to_be_bytes());
            data.splice(at..at, header.into_iter().chain(b.to_be_bytes()));
            cuts.iter_mut().filter(|c| **c > at).for_each(|c| *c += 5);
        }
    }
    Plan { data, cuts }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{strategy::Kind, tls_mod::sample_hello};

    fn go(s: &str, d: &[u8]) -> Plan {
        let Kind::Stream(s) = s.parse::<crate::strategy::Strategy>().unwrap().kind else { panic!() };
        plan(&s, d.to_vec())
    }

    #[test]
    fn tls_record_split() {
        let d = sample_hello("discord.com", 0);
        let mid = proto::tls_sni_range(&d).unwrap().0 + 3;
        let p = go("--tlsrec=midsld --split-pos=1,midsld,endhost", &d);
        assert_eq!(p.cuts, [1, mid, mid + 8 + 5]);
        let first = proto::tls_record_len(&p.data);
        assert_eq!(first, mid);
        assert_eq!(first + proto::tls_record_len(&p.data[first..]), p.data.len());
        assert_eq!([&p.data[5..first], &p.data[first + 5..]].concat(), d[5..]);
        // the hello stays whole when the position is inside the record header
        assert_eq!(go("--tlsrec=3", &d).data, d);
    }
}
