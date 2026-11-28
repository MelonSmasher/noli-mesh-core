package main

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/MelonSmasher/noli-mesh-core/internal/desktop"
)

var version = "0.1.0"

func main() {
	log.SetOutput(io.Discard)
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("noli-mesh " + version)
		return
	}
	if err := desktop.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "noli-mesh:", err.Error())
		os.Exit(1)
	}
}
