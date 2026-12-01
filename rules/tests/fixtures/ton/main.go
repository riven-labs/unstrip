// Connects to the TON network with tonutils-go. Built for the rule tests,
// never run.
package main

import (
	"context"
	"fmt"

	"github.com/xssnick/tonutils-go/liteclient"
)

func main() {
	pool := liteclient.NewConnectionPool()
	fmt.Println(pool.AddConnectionsFromConfigUrl(context.Background(), "https://127.0.0.1/global.config.json"))
}
