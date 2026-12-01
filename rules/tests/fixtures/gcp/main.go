// Builds Google API client options. Built for the rule tests, never run.
package main

import (
	"fmt"

	"google.golang.org/api/option"
)

func main() {
	fmt.Println(option.WithAPIKey("x"), option.WithEndpoint("https://127.0.0.1/"))
}
