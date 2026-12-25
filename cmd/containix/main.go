package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/imleafz/containix/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := app.RunFromEnv(ctx); err != nil {
		os.Exit(1)
	}
}
