// Reads and writes the registry through golang.org/x/sys/windows/registry
// and calls a procedure it loads itself. Built for the rule tests, never run.
package main

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func main() {
	key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err == nil {
		fmt.Println(key.ReadValueNames(0))
		key.Close()
	}
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount")
	fmt.Println(proc.Call())
}
