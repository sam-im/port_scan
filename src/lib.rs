pub mod tcp_syn_scan;
mod util;

use std::io::Result;
use std::net::Ipv4Addr;

// Different types of IPv4 scanners (strategies) will implement
// this trait to provide a uniform interface
// Returns a boolean that indicates if the target port is open or not.
// TODO enum instead of boolean for port state
pub trait Scanner {
    fn scan(&self, iname: &str, target: &Ipv4Addr, port: u16) -> Result<bool>;
}
