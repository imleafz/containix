package main

import (
	"fmt"

	"github.com/imleafz/containix/internal/version"
)

func main() {
	fmt.Println("containix-agent", version.Version)
}
