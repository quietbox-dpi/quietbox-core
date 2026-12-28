//! Strategies are stored as text using zapret's option names, so known-good lines can be pasted.
use crate::{packet::Fooling, proto::{Marker, Pos}, tls_mod::TlsMods};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU8;

const MAX_CUTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Strategy {
    text: String,
    pub kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Needs a packet backend (NFQUEUE, WinDivert).
    Packet(PacketStrategy),
    /// Works on an ordinary socket, so it is usable from the local proxy.
    Stream(StreamStrategy),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    Multi,
    MultiDisorder,
    Faked,
    FakedDisorder,
    HostFake,
}

/// What happens to the real UDP packet. Unlike zapret this can be combined with a `Split`, which
/// only concerns TCP, because one strategy serves both protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpMode {
    /// `ipfrag2`
    IpFrag,
    /// `tamper`, only changes DHT messages
    Tamper,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpIdMode {
    Seq,
    /// a fake shares the id of the segment it imitates
    SeqGroup,
    Rnd,
    Zero,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketStrategy {
    pub fake: bool,
    pub split: Option<Split>,
    pub udp: Option<UdpMode>,
    /// `ipfrag2`: offset in the IP payload, a multiple of 8
    pub udp_frag_pos: usize,
    /// also act on UDP protocols that are not recognized
    pub any_protocol: bool,
    pub cuts: Vec<Pos>,
    pub overlap: Option<Pos>,
    pub overlap_pattern: Vec<u8>,
    pub fake_pattern: Vec<u8>,
    /// which fakes `fakedsplit`/`fakeddisorder` leave out
    pub faked_order: u8,
    /// `hostfakesplit`: send the tail before the real host
    pub tail_first: bool,
    pub mid_host: Option<Pos>,
    pub fake_host: Option<String>,
    pub tls_mods: TlsMods,
    pub fooling: Fooling,
    pub ttl: Option<u8>,
    pub repeats: usize,
    pub ip_id: IpIdMode,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamStrategy {
    pub cuts: Vec<Pos>,
    pub tlsrec: Option<Pos>,
    pub disorder: bool,
    pub oob: bool,
    /// send the first part as a decoy with this TTL before the real one
    pub fake_ttl: Option<NonZeroU8>,
}

impl std::fmt::Display for Strategy {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}
impl From<Strategy> for String {
    fn from(s: Strategy) -> String {
        s.text
    }
}
impl TryFrom<String> for Strategy {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

fn cuts(v: &str) -> Result<Vec<Pos>, String> {
    let list = v.split(',').map(str::parse).collect::<Result<Vec<_>, _>>()?;
    if list.len() > MAX_CUTS { Err(format!("more than {MAX_CUTS} split positions")) } else { Ok(list) }
}

fn number<T: std::str::FromStr>(key: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{key}: invalid number '{v}'"))
}

fn hex(v: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("expected 0xHEX, got '{v}'");
    let h = v.strip_prefix("0x").filter(|h| !h.is_empty() && h.len() % 2 == 0 && h.is_ascii()).ok_or_else(bad)?;
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| bad())).collect()
}

impl std::str::FromStr for Strategy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let args: Vec<(&str, &str)> = s.split_whitespace().map(|a| a.split_once('=').unwrap_or((a, ""))).collect();
        if args.is_empty() {
            return Err("empty strategy".into());
        }
        let packet = args.iter().any(|(k, _)| k.starts_with("--dpi-desync"));
        let kind = if packet { Kind::Packet(parse_packet(&args)?) } else { Kind::Stream(parse_stream(&args)?) };
        let text = s.split_whitespace().collect::<Vec<_>>().join(" ");
        Ok(Strategy { text, kind })
    }
}

fn parse_stream(args: &[(&str, &str)]) -> Result<StreamStrategy, String> {
    let mut s = StreamStrategy::default();
    for &(k, v) in args {
        match (k, v) {
            ("--split-pos", _) => s.cuts = cuts(v)?,
            ("--tlsrec", _) => s.tlsrec = Some(v.parse()?),
            ("--disorder", "") => s.disorder = true,
            ("--oob", "") => s.oob = true,
            // relies on how these kernels resend
            ("--fake-ttl", _) if cfg!(any(target_os = "linux", target_os = "android")) => s.fake_ttl = Some(number(k, v)?),
            _ => return Err(format!("unsupported option '{k}'")),
        }
    }
    if s.cuts.is_empty() && s.tlsrec.is_none() && s.fake_ttl.is_none() {
        return Err("needs --split-pos or --tlsrec".into());
    }
    // all of them change how the first part is sent
    if s.fake_ttl.is_some() && (s.oob || s.disorder) {
        return Err("--fake-ttl does not work with --oob or --disorder".into());
    }
    Ok(s)
}

fn parse_packet(args: &[(&str, &str)]) -> Result<PacketStrategy, String> {
    let mut s = PacketStrategy {
        fake: false,
        split: None,
        udp: None,
        udp_frag_pos: 8, // right behind the UDP header
        any_protocol: false,
        cuts: vec![],
        overlap: None,
        overlap_pattern: vec![0],
        fake_pattern: vec![0],
        faked_order: 0,
        tail_first: false,
        mid_host: None,
        fake_host: None,
        tls_mods: TlsMods::default(),
        fooling: Fooling::default(),
        ttl: None,
        repeats: 1,
        ip_id: IpIdMode::Seq,
    };
    for &(k, v) in args {
        match k {
            "--dpi-desync" => {
                for mode in v.split(',') {
                    let split = match mode {
                        "fake" if !s.fake && s.split.is_none() && s.udp.is_none() => {
                            s.fake = true;
                            continue;
                        }
                        "ipfrag2" | "tamper" => {
                            let udp = if mode == "tamper" { UdpMode::Tamper } else { UdpMode::IpFrag };
                            if s.udp.replace(udp).is_some() {
                                return Err("only one split mode is allowed".into());
                            }
                            continue;
                        }
                        "multisplit" => Split::Multi,
                        "multidisorder" => Split::MultiDisorder,
                        "fakedsplit" => Split::Faked,
                        "fakeddisorder" => Split::FakedDisorder,
                        "hostfakesplit" => Split::HostFake,
                        _ => return Err(format!("unsupported desync mode '{mode}'")),
                    };
                    if s.split.replace(split).is_some() {
                        return Err("only one split mode is allowed".into());
                    }
                }
            }
            "--dpi-desync-ipfrag-pos-udp" => {
                s.udp_frag_pos = number(k, v)?;
                if s.udp_frag_pos == 0 || !s.udp_frag_pos.is_multiple_of(8) {
                    return Err(format!("{k}: invalid '{v}'"));
                }
            }
            "--dpi-desync-any-protocol" => {
                s.any_protocol = match v {
                    "" | "1" => true,
                    "0" => false,
                    _ => return Err(format!("{k}: invalid '{v}'")),
                }
            }
            "--dpi-desync-split-pos" => s.cuts = cuts(v)?,
            "--dpi-desync-split-seqovl" => s.overlap = Some(v.parse()?),
            "--dpi-desync-split-seqovl-pattern" => s.overlap_pattern = hex(v)?,
            "--dpi-desync-fakedsplit-pattern" => s.fake_pattern = hex(v)?,
            "--dpi-desync-fakedsplit-mod" => {
                let n: u8 = number(k, v.strip_prefix("altorder=").unwrap_or(v))?;
                if n & !0x1B != 0 || n >> 3 > 2 {
                    return Err(format!("{k}: altorder must be 0-3 plus 0, 8 or 16"));
                }
                s.faked_order = n;
            }
            "--dpi-desync-hostfakesplit-midhost" => s.mid_host = Some(v.parse()?),
            "--dpi-desync-hostfakesplit-mod" => {
                for item in v.split(',') {
                    match item.split_once('=') {
                        Some(("altorder", "0")) => s.tail_first = false,
                        Some(("altorder", "1")) => s.tail_first = true,
                        Some(("host", h)) if (1..=126).contains(&h.len()) && h.is_ascii() => s.fake_host = Some(h.into()),
                        _ => return Err(format!("{k}: invalid '{item}'")),
                    }
                }
            }
            "--dpi-desync-fake-tls-mod" => s.tls_mods = v.parse()?,
            "--dpi-desync-ttl" => s.ttl = Some(number(k, v)?).filter(|&t| t > 0),
            "--dpi-desync-repeats" => s.repeats = number(k, v)?,
            "--dpi-desync-badseq-increment" => s.fooling.badseq_increment = number(k, v)?,
            "--dpi-desync-badack-increment" => s.fooling.badseq_ack_increment = number(k, v)?,
            "--dpi-desync-fooling" => {
                for f in v.split(',') {
                    match f {
                        "md5sig" => s.fooling.md5sig = true,
                        "badsum" => s.fooling.badsum = true,
                        "badseq" => s.fooling.badseq = true,
                        "ts" => s.fooling.ts = true,
                        "datanoack" => s.fooling.datanoack = true,
                        _ => return Err(format!("unsupported fooling '{f}'")),
                    }
                }
            }
            "--ip-id" => {
                s.ip_id = match v {
                    "seq" => IpIdMode::Seq,
                    "seqgroup" => IpIdMode::SeqGroup,
                    "rnd" => IpIdMode::Rnd,
                    "zero" => IpIdMode::Zero,
                    _ => return Err(format!("{k}: invalid '{v}'")),
                }
            }
            _ => return Err(format!("unsupported option '{k}'")),
        }
    }
    let sends_fakes = s.fake || matches!(s.split, Some(Split::Faked | Split::FakedDisorder | Split::HostFake));
    let f = &s.fooling;
    if !s.fake && s.split.is_none() && s.udp.is_none() {
        return Err("--dpi-desync is missing".into());
    }
    // a fake the server accepts corrupts the connection
    if sends_fakes && s.ttl.is_none() && !(f.md5sig || f.badsum || f.badseq || f.ts || f.datanoack) {
        return Err("fakes need --dpi-desync-ttl or --dpi-desync-fooling".into());
    }
    if !(1..=64).contains(&s.repeats) {
        return Err("repeats must be 1-64".into());
    }
    if matches!(s.split, Some(Split::Multi | Split::Faked))
        && s.overlap.is_some_and(|p| p.marker != Marker::Abs || p.offset < 0)
    {
        return Err("split modes only support a positive number as seqovl".into());
    }
    if s.cuts.is_empty() {
        s.cuts = vec![Pos { marker: Marker::Abs, offset: 2 }];
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips() {
        let t = "--dpi-desync=fake,multidisorder  --dpi-desync-split-pos=1,midsld --dpi-desync-fooling=badseq,md5sig --dpi-desync-repeats=6";
        let s: Strategy = t.parse().unwrap();
        let Kind::Packet(p) = &s.kind else { panic!() };
        assert!(p.fake && p.fooling.md5sig && p.fooling.badseq && !p.fooling.badsum);
        assert_eq!((p.split, p.cuts.len(), p.repeats), (Some(Split::MultiDisorder), 2, 6));
        assert_eq!(s.to_string().parse::<Strategy>().unwrap(), s);
        assert!(matches!("--split-pos=2 --disorder".parse::<Strategy>().unwrap().kind, Kind::Stream(_)));
    }

    #[test]
    fn udp_options() {
        let parse = |t: &str| {
            let Kind::Packet(p) = t.parse::<Strategy>().unwrap().kind else { panic!() };
            (p.fake, p.split, p.udp, p.udp_frag_pos, p.any_protocol)
        };
        assert_eq!(parse("--dpi-desync=ipfrag2"), (false, None, Some(UdpMode::IpFrag), 8, false));
        assert_eq!(
            parse("--dpi-desync=fake,multisplit,ipfrag2 --dpi-desync-ttl=3 --dpi-desync-ipfrag-pos-udp=24 --dpi-desync-any-protocol"),
            (true, Some(Split::Multi), Some(UdpMode::IpFrag), 24, true)
        );
        assert_eq!(parse("--dpi-desync=tamper --dpi-desync-any-protocol=0"), (false, None, Some(UdpMode::Tamper), 8, false));
    }

    #[test]
    fn rejects() {
        for t in [
            "",
            "--disorder",
            "--fake-ttl=0",
            "--fake-ttl=5 --oob",
            "--dpi-desync=fake", // would reach the server
            "--dpi-desync=syndata",
            "--dpi-desync=multisplit,fakedsplit --dpi-desync-ttl=3",
            "--dpi-desync=multisplit --dpi-desync-split-seqovl=midsld",
            "--dpi-desync=multisplit --split-pos=2",
            "--dpi-desync=multisplit --dpi-desync-split-seqovl-pattern=0xzz",
            "--dpi-desync=fakedsplit --dpi-desync-ttl=3 --dpi-desync-fakedsplit-mod=altorder=4",
            "--dpi-desync=ipfrag2,tamper",
            "--dpi-desync=ipfrag2,fake --dpi-desync-ttl=3",
            "--dpi-desync=ipfrag2 --dpi-desync-ipfrag-pos-udp=12",
            "--dpi-desync=ipfrag2 --dpi-desync-ipfrag-pos-udp=0",
            "--dpi-desync=ipfrag2 --dpi-desync-any-protocol=x",
        ] {
            assert!(t.parse::<Strategy>().is_err(), "{t}");
        }
    }
}
