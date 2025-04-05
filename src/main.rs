use port_scan::tcp_syn_scan;

fn main() {
    tcp_syn_scan("enp7s0", "192.168.1.1", 443).unwrap();
}
