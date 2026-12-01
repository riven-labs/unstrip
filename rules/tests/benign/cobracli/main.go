// A command line tool with cobra: counts the lines of the files it is given.
package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	root := &cobra.Command{
		Use:   "count [files]",
		Short: "Count lines",
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, name := range args {
				f, err := os.Open(name)
				if err != nil {
					return err
				}
				lines := 0
				scanner := bufio.NewScanner(f)
				for scanner.Scan() {
					lines++
				}
				f.Close()
				fmt.Println(name, lines)
			}
			return nil
		},
	}
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
