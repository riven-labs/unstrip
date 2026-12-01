// Lists pods with client-go. Built for the rule tests, never run.
package main

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func main() {
	client, err := kubernetes.NewForConfig(&rest.Config{Host: "https://127.0.0.1:6443"})
	if err != nil {
		return
	}
	fmt.Println(client.CoreV1().Pods("").List(context.Background(), metav1.ListOptions{}))
}
