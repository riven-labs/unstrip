// Opens a TLS client with a browser's ClientHello through utls. Built for
// the rule tests, never run.
package main

import (
	"fmt"
	"net"

	utls "github.com/refraction-networking/utls"
)

func main() {
	conn, err := net.Dial("tcp", "127.0.0.1:443")
	if err != nil {
		return
	}
	client := utls.UClient(conn, &utls.Config{ServerName: "example.com"}, utls.HelloChrome_Auto)
	fmt.Println(client.Handshake())
}
