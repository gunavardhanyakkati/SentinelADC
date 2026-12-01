package observability

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

// ContextHandler wraps a slog.Handler and automatically injects the requestID
// from the context into the log record, replacing Node.js AsyncLocalStorage.
type ContextHandler struct {
	slog.Handler
}

// Handle extracts the request ID from ctx and attaches it as a structured attribute.
func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if reqID := RequestIDFromContext(ctx); reqID != "" {
		r.AddAttrs(slog.String("correlationId", reqID))
	}
	return h.Handler.Handle(ctx, r)
}

// WithAttrs returns a new ContextHandler with additional attributes.
func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

// WithGroup returns a new ContextHandler with the given group name.
func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{Handler: h.Handler.WithGroup(name)}
}

// NewLogger creates and configures a structured slog.Logger based on LoggingConfig.
func NewLogger(cfg config.LoggingConfig, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stdout
	}

	var level slog.Level
	switch strings.ToLower(cfg.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: level,
	}

	var baseHandler slog.Handler
	if cfg.Format == config.LogFormatText {
		baseHandler = slog.NewTextHandler(out, opts)
	} else {
		baseHandler = slog.NewJSONHandler(out, opts)
	}

	// Default service attribute matching Node.js winston defaultMeta
	handlerWithMeta := baseHandler.WithAttrs([]slog.Attr{
		slog.String("service", "sentinel-adc"),
	})

	return slog.New(&ContextHandler{Handler: handlerWithMeta})
}
