// Loads the .NET runtime with Ne0nd0g/go-clr. Built for the rule tests,
// never run.
package main

import (
	"fmt"

	clr "github.com/Ne0nd0g/go-clr"
)

func main() {
	fmt.Println(clr.GetInstalledRuntimes(nil))
}
