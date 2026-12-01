// Dials SSH with golang.org/x/crypto/ssh. Built for the rule tests, never run.
package main

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

func main() {
	client, err := ssh.Dial("tcp", "127.0.0.1:22", &ssh.ClientConfig{
		User:            "rules",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		return
	}
	session, err := client.NewSession()
	if err == nil {
		fmt.Println(session.Run("true"))
	}
}
