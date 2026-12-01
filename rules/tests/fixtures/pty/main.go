// Starts a command on a pseudo-terminal with creack/pty. Built for the rule
// tests, never run.
package main

import (
	"fmt"
	"os/exec"

	"github.com/creack/pty"
)

func main() {
	f, err := pty.Start(exec.Command("true"))
	if err == nil {
		f.Close()
	}
	fmt.Println(err)
}
