// Builds an Azure SDK pipeline. Built for the rule tests, never run.
package main

import (
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
)

func main() {
	pipeline := runtime.NewPipeline("rules", "v1", runtime.PipelineOptions{}, &policy.ClientOptions{})
	fmt.Println(pipeline)
}
