// Compiles a WebAssembly module read from a file with wazero. Built for the
// rule tests, never run.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/tetratelabs/wazero"
)

func main() {
	ctx := context.Background()
	runtime := wazero.NewRuntime(ctx)
	defer runtime.Close(ctx)
	code, err := os.ReadFile("module.wasm")
	if err != nil {
		return
	}
	module, err := runtime.Instantiate(ctx, code)
	fmt.Println(module, err)
}
