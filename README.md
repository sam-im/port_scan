Running the binary on linux requires either root privileges or raw network capabilities.

To avoid running as root, set the required capability using:

``` shell
sudo setcap cap_net_raw=eip ./target/debug/port_scan
```
