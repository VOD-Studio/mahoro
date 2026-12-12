# tcpip

This package is based on tcpip 0.2.0 at `5557200cad352fe0c37c8fa391ef215257dca57d`.
Mahoro caps the TCP send MSS at the path payload limit after accounting for
TCP timestamp options, and caps SACK blocks to the available header space. IPv4 tunnels with an MTU below 100 can then forward TCP
without producing oversized packets.
