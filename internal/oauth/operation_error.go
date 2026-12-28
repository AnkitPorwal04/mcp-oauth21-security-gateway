package oauth

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
)

// oauthOperationError keeps the operation separate from the dependency's
// potentially sensitive error message. Callers can still inspect the wrapped
// error, but request logs must use safeErrorFields, not Error().
type oauthOperationError struct {
	operation string
	err       error
}

func (e *oauthOperationError) Error() string { return "oauth: " + e.operation + ": " + e.err.Error() }
func (e *oauthOperationError) Unwrap() error { return e.err }

// operationError must be called with a fixed, developer-defined operation,
// never with a request value or a dependency's error message.
func operationError(operation string, err error) error {
	return &oauthOperationError{operation: operation, err: err}
}

// safeErrorFields returns bounded diagnostics without formatting arbitrary
// dependency errors, which can include database details, URLs, credentials,
// or values derived from an OAuth request.
func safeErrorFields(err error) (operation, cause string) {
	operation = "oauth request"
	var op *oauthOperationError
	if errors.As(err, &op) {
		operation = op.operation
	}
	var networkErr net.Error
	var databaseErr interface{ SQLState() string }
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		cause = "context deadline exceeded"
	case errors.Is(err, context.Canceled):
		cause = "context canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		cause = "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		cause = "connection reset"
	case errors.As(err, &databaseErr):
		cause = "database error"
	case errors.As(err, &networkErr):
		cause = "network error"
		if networkErr.Timeout() {
			cause = "network timeout"
		}
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		cause = "unexpected end of input"
	default:
		cause = "unexpected error"
	}
	return operation, cause
}
