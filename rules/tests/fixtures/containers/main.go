// Builds Docker (Moby) and containerd clients. Built for the rule tests, never run.
package main

import (
	"fmt"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/moby/moby/client"
)

func main() {
	cli, err := client.NewClientWithOpts(client.FromEnv)
	fmt.Println(cli, err)
	c, err := containerd.New("/run/containerd/containerd.sock")
	fmt.Println(c, err)
}
