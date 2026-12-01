// Reads the machine id with denisbrodbeck/machineid. Built for the rule
// tests, never run.
package main

import (
	"fmt"

	"github.com/denisbrodbeck/machineid"
)

func main() {
	fmt.Println(machineid.ID())
}
