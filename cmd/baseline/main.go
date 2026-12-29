// Command baseline checks network device configurations against a configurable baseline.
package main

import (
	"os"

	"github.com/gatework/baseline/command"
)

func main() {
	os.Exit(command.Main(os.Args[1:]))
}
