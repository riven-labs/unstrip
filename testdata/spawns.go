// spawns.go starts goroutines and defers calls in each shape the compiler
// lowers differently, for --goroutines: a named function with arguments, a
// method value, a closure with and without arguments, a call with no
// arguments, and defers in a loop, which go through runtime.deferproc.
package main

import (
	"fmt"
	"os"
	"sync"
)

type worker struct {
	id  int
	out chan<- string
}

//go:noinline
func (w *worker) run(n int, wg *sync.WaitGroup) {
	defer wg.Done()
	w.out <- fmt.Sprintf("worker %d: %d", w.id, n)
}

//go:noinline
func produce(n int, out chan<- string, wg *sync.WaitGroup) {
	defer wg.Done()
	out <- fmt.Sprint("produce ", n)
}

//go:noinline
func tick() { fmt.Fprintln(os.Stderr, "tick") }

//go:noinline
func release(name string) { fmt.Fprintln(os.Stderr, "release", name) }

//go:noinline
func cleanup(names []string) {
	for _, name := range names {
		defer release(name)
	}
}

//go:noinline
func spawn(out chan string, wg *sync.WaitGroup) {
	w := &worker{id: 7, out: out}
	wg.Add(4)
	go produce(1, out, wg)
	go w.run(2, wg)
	go func(n int) {
		defer wg.Done()
		out <- fmt.Sprint("closure ", n)
	}(3)
	go func() {
		defer wg.Done()
		out <- "bare closure"
	}()
	go tick()
}

func main() {
	out := make(chan string, 8)
	var wg sync.WaitGroup
	spawn(out, &wg)
	wg.Wait()
	close(out)
	for s := range out {
		fmt.Println(s)
	}
	cleanup(os.Args)
}
