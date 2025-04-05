use std::{net::Ipv4Addr, str::FromStr};

use port_scan::tcp_syn_scan;

fn main() {
    let target = Ipv4Addr::from_str("192.168.1.1").unwrap();
    let _ = tcp_syn_scan("enp7s0", &target, 443).unwrap();
}
