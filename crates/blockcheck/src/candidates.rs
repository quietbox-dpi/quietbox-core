//! What to try, cheapest and least intrusive first.
use core_engine::strategy::{Kind, Split, Strategy};

const CUTS: [&str; 15] = [
    "2", "1", "sniext+1", "host+1", "midsld", "1,midsld", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1",
    "5", // right behind the TLS record header
    "sniext+4", "sld+1", "endhost-1", "1,sniext+1", "2,host+1", "sniext+1,midsld", "host+1,midsld,endhost-1",
];

/// These break some servers, so they are only worth it if nothing else works.
pub(crate) fn is_risky(s: &Strategy) -> bool {
    let p = match &s.kind {
        Kind::Packet(p) => p,
        // Akamai, Azure and IIS keep the urgent byte in the stream, which ruins the ClientHello.
        Kind::Stream(s) => return s.oob,
    };
    // Azure resets on md5sig and ts fakes; Windows servers keep the junk of a disorder overlap.
    p.fooling.md5sig || p.fooling.ts || (p.split == Some(Split::MultiDisorder) && p.overlap.is_some())
}

fn parse(list: Vec<String>) -> Vec<Strategy> {
    list.iter().map(|s| s.parse().expect("built-in strategies are valid")).collect()
}

/// For the local proxy.
pub fn stream_candidates() -> Vec<Strategy> {
    // Only Linux kernels resend an urgent byte correctly after the first copy expired.
    let oob: &[&str] = if cfg!(any(target_os = "linux", target_os = "android")) { &[" --oob", " --oob --disorder"] } else { &[" --oob"] };
    let mut v = vec![];
    // Disorder after plain cuts: every connection waits for the kernel to resend the expired part. Then what `is_risky`.
    for modes in [&[""][..], &[" --disorder"], oob] {
        for mode in modes {
            v.extend(CUTS.iter().map(|c| format!("--split-pos={c}{mode}")));
        }
        for mode in modes {
            for rec in ["midsld", "sniext+1", "sniext+4", "host+1", "sld+1"] {
                if mode.is_empty() {
                    v.push(format!("--tlsrec={rec}")); // the modes only act on cuts
                }
                v.extend(["midsld", "1,midsld", "1"].iter().map(|c| format!("--tlsrec={rec} --split-pos={c}{mode}")));
            }
        }
    }
    parse(v)
}

/// For a packet backend.
pub fn packet_candidates() -> Vec<Strategy> {
    let mut v = vec![];
    for mode in ["multisplit", "multidisorder"] {
        v.extend(CUTS.iter().map(|c| format!("--dpi-desync={mode} --dpi-desync-split-pos={c}")));
    }
    // 10 leaves room for the overlap even if the first packet is full
    for cuts in ["10", "10,sniext+1", "10,sniext+4", "10,midsld"] {
        v.push(format!("--dpi-desync=multisplit --dpi-desync-split-pos={cuts} --dpi-desync-split-seqovl=1"));
    }
    for (cut, overlap) in [("2", 336), ("1", 336), ("1", 681), ("2", 652), ("sniext+1", 336)] {
        // as zeros, then as the start of a ClientHello
        for pattern in ["", " --dpi-desync-split-seqovl-pattern=0x1603010200010001fc0303"] {
            v.push(format!("--dpi-desync=multisplit --dpi-desync-split-pos={cut} --dpi-desync-split-seqovl={overlap}{pattern}"));
        }
    }

    let modes = [
        "fake",
        "fake,multisplit --dpi-desync-split-pos=1,midsld",
        "fake,multidisorder --dpi-desync-split-pos=1,midsld",
        "fakedsplit --dpi-desync-split-pos=midsld",
        "fakeddisorder --dpi-desync-split-pos=midsld",
        "hostfakesplit",
        "hostfakesplit --dpi-desync-hostfakesplit-midhost=midsld",
        "fake,fakedsplit --dpi-desync-split-pos=1",
    ];
    let more_modes = [
        "fake --dpi-desync-repeats=6",
        "fake --dpi-desync-fake-tls-mod=rnd,rndsni,dupsid,padencap",
        "fake --dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com",
        "fake,multidisorder --dpi-desync-split-pos=1,midsld --dpi-desync-repeats=6",
        "fake,fakeddisorder --dpi-desync-split-pos=midsld",
        "fake,hostfakesplit",
        "fakedsplit --dpi-desync-split-pos=1 --dpi-desync-fakedsplit-mod=altorder=1",
        "hostfakesplit --dpi-desync-hostfakesplit-mod=altorder=1",
    ];
    let mut add = |modes: &[&str], limit: &str| v.extend(modes.iter().map(|m| format!("--dpi-desync={m} --dpi-desync-{limit}")));
    // Low TTLs die before the server and never confuse it.
    for ttl in 2..=12 {
        add(&modes, &format!("ttl={ttl}"));
    }
    for fooling in ["badseq", "badsum", "datanoack"] {
        add(&modes, &format!("fooling={fooling}"));
    }
    for limit in ["ttl=3", "ttl=4", "ttl=5", "ttl=6", "ttl=8", "fooling=badseq", "fooling=badsum"] {
        add(&more_modes, limit);
    }
    // from here on `is_risky`
    for fooling in ["md5sig", "ts"] {
        add(&modes, &format!("fooling={fooling}"));
    }
    for (cut, overlap) in [("2", "1"), ("sniext+1", "sniext"), ("sniext+4", "sniext+3"), ("midsld", "midsld-1"), ("2,midsld", "1")] {
        v.push(format!("--dpi-desync=multidisorder --dpi-desync-split-pos={cut} --dpi-desync-split-seqovl={overlap}"));
    }
    parse(v)
}

#[cfg(test)]
mod tests {
    use core_engine::strategy::Kind;

    #[test]
    fn all_valid() {
        assert!(super::stream_candidates().iter().all(|s| matches!(s.kind, Kind::Stream(_))));
        assert!(super::packet_candidates().iter().all(|s| matches!(s.kind, Kind::Packet(_))));
    }

    #[test]
    fn plain_then_disorder_then_oob() {
        let v = super::stream_candidates();
        assert!(v.iter().map(super::is_risky).is_sorted());
        assert!(v.iter().filter(|s| !super::is_risky(s)).map(|s| s.to_string().contains("--disorder")).is_sorted());
    }

    #[test]
    fn what_breaks_servers_comes_last() {
        let v = super::packet_candidates();
        assert!(v.iter().map(super::is_risky).is_sorted());
        assert_eq!(v.iter().filter(|s| super::is_risky(s)).count(), 21);
    }

    #[test]
    fn no_duplicates() {
        for v in [super::stream_candidates(), super::packet_candidates()] {
            let texts: std::collections::HashSet<_> = v.iter().map(|s| s.to_string()).collect();
            assert_eq!(texts.len(), v.len());
        }
        assert!(super::stream_candidates().iter().all(|s| matches!(&s.kind, Kind::Stream(s) if !s.cuts.is_empty() || !(s.oob || s.disorder))));
    }
}
