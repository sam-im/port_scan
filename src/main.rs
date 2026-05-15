use port_scan::{tcp_syn_scan::TcpSyn, Scanner};
use std::{net::Ipv4Addr, str::FromStr};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("Usage: ./port_scan enps6f0 192.168.1.1 443");
        std::process::exit(1);
    }
    let interface = args[1].as_str();
    let target_ipv4 = args[2].as_str();
    let target_port = args[3].as_str();

    let result = TcpSyn
        .scan(
            interface,
            &Ipv4Addr::from_str(target_ipv4).unwrap(),
            u16::from_str(target_port).unwrap(),
        )
        .unwrap();
    println!("{}", result);
}
