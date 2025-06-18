use port_scan::{Scanner, tcp_syn_scan::TcpSyn};
use std::{net::Ipv4Addr, str::FromStr};

fn main() {
    let result = TcpSyn.scan("enp7s0", &Ipv4Addr::from_str("192.168.1.1").unwrap(), 443);
    println!("{}", result.unwrap());
}

// TODO arg parse
