use std::io::{Error, ErrorKind, Result};
use std::net::Ipv4Addr;

use pnet::datalink::NetworkInterface;

pub fn self_ipv4_addr(interface: &NetworkInterface) -> Result<Ipv4Addr> {
    let addr = interface.ips.iter().find_map(|ip| {
        if let pnet::ipnetwork::IpNetwork::V4(ipv4) = ip {
            Some(ipv4.ip())
        } else {
            None
        }
    });
    addr.ok_or_else(|| io_error("failed to get interface ipv4 address"))
}

pub fn get_interface(interface_name: &str) -> Result<NetworkInterface> {
    let interfaces = pnet::datalink::interfaces();
    let interface = interfaces
        .into_iter()
        .find(|iface| iface.name == interface_name);
    interface.ok_or_else(|| io_error("failed to get interface"))
}

pub fn io_error(msg: &str) -> Error {
    Error::new(ErrorKind::Other, msg)
}
