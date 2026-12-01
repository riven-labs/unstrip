// Reads the clipboard with atotto/clipboard. Built for the rule tests,
// never run.
package main

import (
	"fmt"

	"github.com/atotto/clipboard"
)

func main() {
	fmt.Println(clipboard.ReadAll())
}
