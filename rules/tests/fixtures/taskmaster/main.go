// Connects to the Windows task scheduler with capnspacehook/taskmaster.
// Built for the rule tests, never run.
package main

import (
	"fmt"

	"github.com/capnspacehook/taskmaster"
)

func main() {
	service, err := taskmaster.Connect()
	if err != nil {
		return
	}
	defer service.Disconnect()
	fmt.Println(service.GetRegisteredTasks())
}
