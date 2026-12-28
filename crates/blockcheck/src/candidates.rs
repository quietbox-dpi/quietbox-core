//! What to try, cheapest and least intrusive first.
use core_engine::strategy::Strategy;

// Turkcell misses a hello whose first segment has 3-8 bytes, but reassembles it after any other cut.
const CUTS: [&str; 8] = ["5", "2", "1", "sniext+1", "host+1", "midsld", "1,midsld", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"];

fn parse(list: Vec<String>) -> Vec<Strategy> {
    list.iter().map(|s| s.parse().expect("built-in strategies are valid")).collect()
}

/// For the local proxy.
pub fn stream_candidates() -> Vec<Strategy> {
    // Only Linux kernels resend an urgent byte correctly after the first copy expired.
    let modes: &[&str] = if cfg!(any(target_os = "linux", target_os = "android")) { &["", " --disorder", " --oob", " --oob --disorder"] } else { &["", " --disorder", " --oob"] };
    let mut v = vec![];
    for mode in modes {
        v.extend(CUTS.iter().map(|c| format!("--split-pos={c}{mode}")));
    }
    for mode in modes {
        v.push(format!("--tlsrec=midsld{mode}"));
        for rec in ["sniext+1", "sniext+4"] {
            v.extend(["midsld", "1,midsld"].iter().map(|c| format!("--tlsrec={rec} --split-pos={c}{mode}")));
        }
    }
    if cfg!(any(target_os = "linux", target_os = "android")) {
        // the decoy has to pass the DPI and expire before the server
        v.extend((2..=10).map(|ttl| format!("--fake-ttl={ttl}")));
    }
    parse(v)
}

/// For a packet backend.
pub fn packet_candidates() -> Vec<Strategy> {
    let mut v = vec![];
    for mode in ["multisplit", "multidisorder"] {
        v.extend(CUTS.iter().map(|c| format!("--dpi-desync={mode} --dpi-desync-split-pos={c}")));
    }
    v.push("--dpi-desync=multisplit --dpi-desync-split-pos=10,midsld --dpi-desync-split-seqovl=1".into());
    v.push("--dpi-desync=multisplit --dpi-desync-split-pos=2 --dpi-desync-split-seqovl=336".into());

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
    // Low TTLs die before the server and never confuse it. Azure resets connections with md5sig or ts fakes.
    let limits = (2..=10)
        .map(|t| format!("ttl={t}"))
        .chain(["fooling=badseq", "fooling=badsum", "fooling=md5sig", "fooling=ts", "fooling=datanoack"].map(String::from));
    for limit in limits {
        v.extend(modes.iter().map(|m| format!("--dpi-desync={m} --dpi-desync-{limit}")));
    }
    v.push("--dpi-desync=fake --dpi-desync-fake-tls-mod=rnd,rndsni,dupsid,padencap --dpi-desync-fooling=badseq".into());
    v.push("--dpi-desync=fake --dpi-desync-repeats=6 --dpi-desync-ttl=5".into());
    // Last, because Windows servers keep the junk and reset the connection.
    for (cut, overlap) in [("2", "1"), ("sniext+1", "sniext"), ("midsld", "midsld-1")] {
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
    fn what_breaks_servers_comes_after_low_ttls() {
        let v: Vec<String> = super::packet_candidates().iter().map(|s| s.to_string()).collect();
        let ttl = v.iter().position(|s| s.contains("-ttl=10")).unwrap();
        let risky = |s: &String| s.contains("md5sig") || s.contains("fooling=ts") || (s.contains("multidisorder") && s.contains("seqovl"));
        assert!(v.iter().position(risky).unwrap() > ttl);
    }
}
