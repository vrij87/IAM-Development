package observability

import (
	"log/slog"
	"os"
)

// NewLogger constructs a structured JSON slog.Logger.
func NewLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
}
