// Runs a SOCKS5 server with armon/go-socks5. Built for the rule tests,
// never run.
package main

import (
	"fmt"

	"github.com/armon/go-socks5"
)

func main() {
	server, err := socks5.New(&socks5.Config{})
	if err != nil {
		return
	}
	fmt.Println(server.ListenAndServe("tcp", "127.0.0.1:1080"))
}
