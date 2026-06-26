package errors

import "fmt"

type ErrorType string

const (
	ErrTypeNetwork   ErrorType = "network_error"
	ErrTypeTimeout   ErrorType = "timeout_error"
	ErrTypeAuth      ErrorType = "auth_error"
	ErrTypeWAF       ErrorType = "waf_blocked"
	ErrTypeRateLimit ErrorType = "rate_limited"
	ErrTypeInternal  ErrorType = "internal_error"
)

type ClassifiedError struct {
	Type    ErrorType
	Message string
	Err     error
}

func (e *ClassifiedError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Type, e.Message, e.Err)
	}
	return fmt.Sprintf("[%s] %s", e.Type, e.Message)
}

func New(errType ErrorType, message string, err error) *ClassifiedError {
	return &ClassifiedError{
		Type:    errType,
		Message: message,
		Err:     err,
	}
}
