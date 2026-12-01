// Prints a greeting. The rules lint requires that no rule fires on it.
package main

import (
	"fmt"
	"os"
)

func main() {
	name := "world"
	if len(os.Args) > 1 {
		name = os.Args[1]
	}
	fmt.Println("hello,", name)
}
