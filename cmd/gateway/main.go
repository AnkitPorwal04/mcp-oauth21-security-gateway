// Command gateway runs the MCP OAuth 2.1 security gateway HTTP server.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if err := run(logger); err != nil {
		logger.Error("gateway exited with error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info(
		"starting MCP OAuth 2.1 security gateway",
		"environment", cfg.Environment,
		"address", cfg.HTTPAddr,
	)

	srv := server.New(cfg, logger)
	if err := srv.ListenAndServe(ctx); err != nil {
		return fmt.Errorf("run HTTP server: %w", err)
	}

	logger.Info("gateway stopped cleanly")
	return nil
}
