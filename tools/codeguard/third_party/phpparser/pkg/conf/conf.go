package conf

import (
	"codeguard/third_party/phpparser/pkg/errors"
	"codeguard/third_party/phpparser/pkg/version"
)

type Config struct {
	Version          *version.Version
	ErrorHandlerFunc func(e *errors.Error)
}
