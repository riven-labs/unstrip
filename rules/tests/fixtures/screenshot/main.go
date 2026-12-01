// Captures the screen with kbinani/screenshot. Built for the rule tests,
// never run.
package main

import (
	"fmt"

	"github.com/kbinani/screenshot"
)

func main() {
	img, err := screenshot.CaptureDisplay(0)
	fmt.Println(img.Bounds(), err)
}
