// Dials QUIC with quic-go. Built for the rule tests, never run.
package main

import (
	"context"
	"crypto/tls"
	"fmt"

	"github.com/quic-go/quic-go"
)

func main() {
	conn, err := quic.DialAddr(context.Background(), "127.0.0.1:4433", &tls.Config{NextProtos: []string{"rules"}}, nil)
	fmt.Println(conn, err)
}
