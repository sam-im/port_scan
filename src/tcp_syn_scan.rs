use crate::util::{get_interface, io_error, self_ipv4_addr};
use crate::Scanner;

use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use pnet::{
    packet::{
        ip::IpNextHeaderProtocols,
        tcp::{ipv4_checksum, MutableTcpPacket, TcpFlags},
    },
    transport::{tcp_packet_iter, transport_channel, TransportChannelType, TransportProtocol},
};

// tcp word size in bytes
const TCP_WORD_SIZE: u8 = 4;
// tcp minimum data offset in words
const TCP_MIN_DATA_OFFSET: usize = 5;
// tcp minimum header size in bytes
const TCP_MIN_HEADER_SIZE: u8 = TCP_WORD_SIZE * TCP_MIN_DATA_OFFSET as u8; // word size in bytes * min data offset

pub struct TcpSyn;

impl Scanner for TcpSyn {
    fn scan(&self, iname: &str, target: &Ipv4Addr, port: u16) -> io::Result<bool> {
        let interface = get_interface(iname)?;
        let interface_ipv4 = self_ipv4_addr(&interface)?;

        let target_ipv4 = *target;
        let target_ip = IpAddr::V4(target_ipv4);

        let mut buffer = vec![0u8; TCP_MIN_HEADER_SIZE.into()];
        let mut tcp_packet = MutableTcpPacket::new(&mut buffer)
            .ok_or(io_error("failed to create MutableTcpPacket"))?;

        // TODO: either set a random source port or accept it as arg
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

        println!("SYN sent");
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
                    if packet.get_flags() & (TcpFlags::SYN | TcpFlags::ACK) != 0 {
                        println!("ACK packet received");
                        return Ok(true);
                    }
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        println!("Timeout");
        Ok(false)
    }
}
