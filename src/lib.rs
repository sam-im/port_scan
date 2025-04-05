use std::io::{Error, Result};
use std::str::FromStr;
use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use pnet::{
    datalink::NetworkInterface,
    packet::{
        ip::IpNextHeaderProtocols,
        tcp::{ipv4_checksum, MutableTcpPacket, TcpFlags},
    },
    transport::{tcp_packet_iter, transport_channel, TransportChannelType, TransportProtocol},
};

const TCP_WORD_SIZE: u8 = 4; // 32 bit word in bytes
const TCP_MIN_DATA_OFFSET: usize = 5; // TCP data offset field
const TCP_MIN_HEADER_SIZE: u8 = TCP_WORD_SIZE * TCP_MIN_DATA_OFFSET as u8; // word size in bytes * min data offset

pub fn tcp_syn_scan(interface_name: &str, target: &str, port: u16) -> Result<()> {
    let interface = get_interface(interface_name)?;
    let interface_ipv4 = self_ipv4_addr(&interface)?;

    let target_ipv4 = Ipv4Addr::from_str(target).expect("failed to parse target ip address");
    let target_ip = IpAddr::V4(target_ipv4);

    let mut buffer = vec![0u8; TCP_MIN_HEADER_SIZE.into()];
    let mut tcp_packet =
        MutableTcpPacket::new(&mut buffer).ok_or(io_error("failed to create MutableTcpPacket"))?;
    tcp_packet.set_source(12345);
    tcp_packet.set_destination(port);
    tcp_packet.set_sequence(0);
    tcp_packet.set_flags(TcpFlags::SYN);
    tcp_packet.set_data_offset(5);
    tcp_packet.set_checksum(ipv4_checksum(
        &tcp_packet.to_immutable(),
        &interface_ipv4,
        &target_ipv4,
    ));

    let protocol =
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp));
    let (mut tx, mut rx) = transport_channel(4096, protocol)?;

    tx.send_to(tcp_packet, target_ip)?;
    println!("TCP SYN sent");

    println!("waiting for ACK");
    let mut iter = tcp_packet_iter(&mut rx);

    let timeout = Duration::from_secs(3);
    let start_time = Instant::now();

    loop {
        if start_time.elapsed() >= timeout {
            break;
        }
        match iter.next_with_timeout(timeout - start_time.elapsed()) {
            Ok(Some((packet, ip_addr))) if ip_addr.eq(&target_ip) => {
                println!("Host {} replied with {:?}", ip_addr, packet);
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    Ok(())
}

fn self_ipv4_addr(interface: &NetworkInterface) -> Result<Ipv4Addr> {
    let addr = interface.ips.iter().find_map(|ip| {
        if let pnet::ipnetwork::IpNetwork::V4(ipv4) = ip {
            Some(ipv4.ip())
        } else {
            None
        }
    });
    addr.ok_or_else(|| io_error("failed to get interface ipv4 address"))
}

fn get_interface(interface_name: &str) -> Result<NetworkInterface> {
    let interfaces = pnet::datalink::interfaces();
    let interface = interfaces
        .into_iter()
        .find(|iface| iface.name == interface_name);
    interface.ok_or_else(|| io_error("failed to get interface"))
}

fn io_error(msg: &str) -> Error {
    Error::new(ErrorKind::Other, msg)
}
