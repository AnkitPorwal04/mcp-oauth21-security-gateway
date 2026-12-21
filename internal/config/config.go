// Package config loads and validates runtime configuration for the security gateway.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	envHTTPAddr             = "GATEWAY_HTTP_ADDR"
	envEnvironment          = "GATEWAY_ENV"
	envShutdownTimeout      = "GATEWAY_SHUTDOWN_TIMEOUT"
	envHTTPReadHeader       = "GATEWAY_HTTP_READ_HEADER_TIMEOUT"
	envHTTPReadTimeout      = "GATEWAY_HTTP_READ_TIMEOUT"
	envWriteTimeout         = "GATEWAY_HTTP_WRITE_TIMEOUT"
	envHTTPIdleTimeout      = "GATEWAY_HTTP_IDLE_TIMEOUT"
	defaultHTTPAddr         = ":8080"
	defaultEnvironment      = "development"
	defaultShutdownTimeout  = 10 * time.Second
	defaultReadHeaderBudget = 5 * time.Second
	defaultReadBudget       = 15 * time.Second
	defaultWriteBudget      = 15 * time.Second
	defaultIdleBudget       = 60 * time.Second
)

// Config holds the validated runtime settings for the gateway process.
type Config struct {
	HTTPAddr        string
	Environment     string
	ShutdownTimeout time.Duration
	HTTP            HTTPConfig
}

// HTTPConfig holds the HTTP server timeout settings.
type HTTPConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
}

// Defaults returns the safe baseline configuration used when environment
// variables are not explicitly set.
func Defaults() Config {
	return Config{
		HTTPAddr:        defaultHTTPAddr,
		Environment:     defaultEnvironment,
		ShutdownTimeout: defaultShutdownTimeout,
		HTTP: HTTPConfig{
			ReadHeaderTimeout: defaultReadHeaderBudget,
			ReadTimeout:       defaultReadBudget,
			WriteTimeout:      defaultWriteBudget,
			IdleTimeout:       defaultIdleBudget,
		},
	}
}

// Load reads configuration from the process environment and validates it.
func Load() (Config, error) {
	return load(os.LookupEnv)
}

type lookupFunc func(string) (string, bool)

func load(lookup lookupFunc) (Config, error) {
	cfg := Defaults()

	if raw, ok := lookup(envHTTPAddr); ok {
		cfg.HTTPAddr = strings.TrimSpace(raw)
	}
	if raw, ok := lookup(envEnvironment); ok {
		cfg.Environment = strings.TrimSpace(raw)
	}

	var errs []error
	cfg.ShutdownTimeout = durationFromLookup(lookup, envShutdownTimeout, cfg.ShutdownTimeout, &errs)
	cfg.HTTP.ReadHeaderTimeout = durationFromLookup(lookup, envHTTPReadHeader, cfg.HTTP.ReadHeaderTimeout, &errs)
	cfg.HTTP.ReadTimeout = durationFromLookup(lookup, envHTTPReadTimeout, cfg.HTTP.ReadTimeout, &errs)
	cfg.HTTP.WriteTimeout = durationFromLookup(lookup, envWriteTimeout, cfg.HTTP.WriteTimeout, &errs)
	cfg.HTTP.IdleTimeout = durationFromLookup(lookup, envHTTPIdleTimeout, cfg.HTTP.IdleTimeout, &errs)

	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func durationFromLookup(lookup lookupFunc, name string, fallback time.Duration, errs *[]error) time.Duration {
	raw, ok := lookup(name)
	if !ok {
		return fallback
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		*errs = append(*errs, fmt.Errorf("%s must not be empty", name))
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s must be a valid duration: %w", name, err))
		return fallback
	}
	return parsed
}

// Validate checks that all configuration values are present and safe to use.
func (c Config) Validate() error {
	var errs []error

	if err := validateHTTPAddr(c.HTTPAddr); err != nil {
		errs = append(errs, fmt.Errorf("HTTPAddr: %w", err))
	}
	if !isSupportedEnvironment(c.Environment) {
		errs = append(errs, fmt.Errorf(
			"environment %q must be one of development, test, staging, production",
			c.Environment,
		))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (ShutdownTimeout) must be greater than zero", envShutdownTimeout))
	}
	if c.HTTP.ReadHeaderTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.ReadHeaderTimeout) must be greater than zero", envHTTPReadHeader))
	}
	if c.HTTP.ReadTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.ReadTimeout) must be greater than zero", envHTTPReadTimeout))
	}
	if c.HTTP.WriteTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.WriteTimeout) must be greater than zero", envWriteTimeout))
	}
	if c.HTTP.IdleTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.IdleTimeout) must be greater than zero", envHTTPIdleTimeout))
	}

	return errors.Join(errs...)
}

func validateHTTPAddr(addr string) error {
	if addr == "" {
		return errors.New("must not be empty")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be in host:port form: %w", err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("port %q must be an integer between 1 and 65535", port)
	}
	return nil
}

func isSupportedEnvironment(environment string) bool {
	switch environment {
	case "development", "test", "staging", "production":
		return true
	default:
		return false
	}
}
