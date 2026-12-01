// Resolves a system call number with C-Sto/BananaPhone. Built for the rule
// tests, never run.
package main

import (
	"fmt"

	bananaphone "github.com/C-Sto/BananaPhone/pkg/BananaPhone"
)

func main() {
	bp, err := bananaphone.NewBananaPhone(bananaphone.AutoBananaPhoneMode)
	if err != nil {
		return
	}
	fmt.Println(bp.GetSysID("NtAllocateVirtualMemory"))
}
