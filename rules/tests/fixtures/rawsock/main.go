// Opens an ICMP socket with golang.org/x/net/icmp. Built for the rule tests,
// never run.
package main

import (
	"fmt"
	"net"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func main() {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return
	}
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 1, Seq: 1}}
	data, _ := msg.Marshal(nil)
	fmt.Println(conn.WriteTo(data, &net.IPAddr{IP: net.IPv4(127, 0, 0, 1)}))
}
