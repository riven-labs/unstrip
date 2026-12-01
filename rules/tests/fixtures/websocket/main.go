// Dials a WebSocket with gorilla/websocket. Built for the rule tests, never run.
package main

import (
	"fmt"

	"github.com/gorilla/websocket"
)

func main() {
	conn, _, err := websocket.DefaultDialer.Dial("ws://127.0.0.1:9/", nil)
	if err == nil {
		conn.Close()
	}
	fmt.Println(err)
}
