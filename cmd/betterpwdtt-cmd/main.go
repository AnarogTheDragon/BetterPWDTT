package main

import (
	"os"

	"betterpwdtt/backend"
)

func main() {
	os.Exit(backend.RunHeadlessCLI(os.Args[1:], os.Stdout, os.Stderr))
}
