use std::io::{Error, Result};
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

const TCP_HEADER_LEN: usize = 20;

pub fn tcp_syn_scan(interface_name: &str, target: &Ipv4Addr, port: u16) -> Result<()> {
    // quickly create a new IO Error
    let io_error = |str| {
        Error::new(ErrorKind::Other, str)
    };

    let protocol =
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp));
    let (mut tx, mut rx) = transport_channel(4096, protocol)?;

    let mut buffer = vec![0u8; TCP_HEADER_LEN];

    let mut tcp_packet = MutableTcpPacket::new(&mut buffer).ok_or(io_error("failed to create MutableTcpPacket"))?;

    tcp_packet.set_source(12345);
    tcp_packet.set_destination(port);
    tcp_packet.set_sequence(0);
    tcp_packet.set_flags(TcpFlags::SYN);
    tcp_packet.set_data_offset(5);

    let interface = get_interface(interface_name).ok_or(io_error("failed to get interface"))?;
    let interface_ip = self_ip(&interface).ok_or(io_error("failed to get interface ip"))?;

    let checksum = ipv4_checksum(&tcp_packet.to_immutable(), &interface_ip, &target);
    tcp_packet.set_checksum(checksum);

    let target_ip_addr = IpAddr::V4(*target);
    tx.send_to(tcp_packet, target_ip_addr)?;
    println!("tcp syn packet sent");

    let mut iter = tcp_packet_iter(&mut rx);

    let timeout = Duration::from_secs(3);
    let start_time = Instant::now();

    println!("waiting reply");
    loop {
        if start_time.elapsed() >= timeout {
            break;
        }

        match iter.next_with_timeout(timeout - start_time.elapsed()) {
            Ok(Some((packet, ip_addr))) if ip_addr.eq(&target_ip_addr) => {
                println!("{} replied with {:?}", ip_addr, packet);
            },
            Ok(_) => continue,
            Err(_) => break,
        }
    }

    println!("done");
    Ok(())
}

fn self_ip(interface: &NetworkInterface) -> Option<Ipv4Addr> {
    interface.ips.iter().find_map(|ip| {
        if let pnet::ipnetwork::IpNetwork::V4(ipv4) = ip {
            Some(ipv4.ip())
        } else {
            None
        }
    })
}

fn get_interface(interface_name: &str) -> Option<NetworkInterface> {
    let interfaces = pnet::datalink::interfaces();
    let interface = interfaces
        .into_iter()
        .find(|iface| iface.name == interface_name);

    return interface;
}
