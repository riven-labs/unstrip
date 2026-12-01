// Reads YAML and draws a terminal UI with tview. Built for the rule tests,
// never run.
package main

import (
	"fmt"
	"os"

	"github.com/rivo/tview"
	"gopkg.in/yaml.v3"
)

func main() {
	var config map[string]string
	data, _ := os.ReadFile("config.yaml")
	fmt.Println(yaml.Unmarshal(data, &config))
	fmt.Println(tview.NewApplication().SetRoot(tview.NewBox(), true).Run())
}
