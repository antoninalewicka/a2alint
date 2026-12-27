// Command a2alint lints and validates A2A Agent Card files and endpoints.
package main

import (
	"flag"
	"fmt"
	"os"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("a2alint %s\n", version)
		return
	}

	fmt.Fprintln(os.Stderr, "a2alint: linter implementation coming soon")
}
