// Command irkit is an incident response toolkit for AI agents and terminals.
package main

import (
	"os"

	"github.com/c4bbage/irkit/internal/cli"
)

func main() {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, cwd))
}
