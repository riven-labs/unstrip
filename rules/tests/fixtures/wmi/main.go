// Runs a WMI query with yusufpapurcu/wmi, which goes through go-ole. Built
// for the rule tests, never run.
package main

import (
	"fmt"

	"github.com/yusufpapurcu/wmi"
)

type Win32_OperatingSystem struct {
	Caption string
}

func main() {
	var dst []Win32_OperatingSystem
	fmt.Println(wmi.Query("SELECT Caption FROM Win32_OperatingSystem", &dst))
}
