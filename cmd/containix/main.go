package main

import (
	"log/slog"
	"os"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/server"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load()
	if err != nil {
		log.Error("load config", "error", err)
		os.Exit(1)
	}
	if err := server.Run(cfg, log); err != nil {
		log.Error("server exited", "error", err)
		os.Exit(1)
	}
}
