// Reads host information and the process list with gopsutil. Built for the
// rule tests, never run.
package main

import (
	"fmt"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/process"
)

func main() {
	fmt.Println(host.Info())
	fmt.Println(process.Processes())
}
