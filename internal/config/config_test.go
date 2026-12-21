package config

import (
	"strings"
	"testing"
	"time"
)

func mapLookup(values map[string]string) lookupFunc {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	got, err := load(mapLookup(nil))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}

	want := Defaults()
	if got != want {
		t.Fatalf("load() = %+v, want %+v", got, want)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		envHTTPAddr:        " 127.0.0.1:9090 ",
		envEnvironment:     " production ",
		envShutdownTimeout: "25s",
		envHTTPReadHeader:  "2s",
		envHTTPReadTimeout: "12s",
		envWriteTimeout:    "20s",
		envHTTPIdleTimeout: "90s",
	}

	got, err := load(mapLookup(env))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}

	if got.HTTPAddr != "127.0.0.1:9090" {
		t.Errorf("HTTPAddr = %q, want %q", got.HTTPAddr, "127.0.0.1:9090")
	}
	if got.Environment != "production" {
		t.Errorf("Environment = %q, want %q", got.Environment, "production")
	}
	if got.ShutdownTimeout != 25*time.Second {
		t.Errorf("ShutdownTimeout = %s, want 25s", got.ShutdownTimeout)
	}
	if got.HTTP.ReadHeaderTimeout != 2*time.Second {
		t.Errorf("HTTP.ReadHeaderTimeout = %s, want 2s", got.HTTP.ReadHeaderTimeout)
	}
	if got.HTTP.ReadTimeout != 12*time.Second {
		t.Errorf("HTTP.ReadTimeout = %s, want 12s", got.HTTP.ReadTimeout)
	}
	if got.HTTP.WriteTimeout != 20*time.Second {
		t.Errorf("HTTP.WriteTimeout = %s, want 20s", got.HTTP.WriteTimeout)
	}
	if got.HTTP.IdleTimeout != 90*time.Second {
		t.Errorf("HTTP.IdleTimeout = %s, want 90s", got.HTTP.IdleTimeout)
	}
}

func TestLoadInvalidValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name:    "empty HTTP address",
			env:     map[string]string{envHTTPAddr: "   "},
			wantErr: "HTTPAddr",
		},
		{
			name:    "HTTP address without port",
			env:     map[string]string{envHTTPAddr: "localhost"},
			wantErr: "HTTPAddr",
		},
		{
			name:    "HTTP port out of range",
			env:     map[string]string{envHTTPAddr: ":70000"},
			wantErr: "HTTPAddr",
		},
		{
			name:    "HTTP port not numeric",
			env:     map[string]string{envHTTPAddr: ":http"},
			wantErr: "HTTPAddr",
		},
		{
			name:    "unsupported environment",
			env:     map[string]string{envEnvironment: "qa"},
			wantErr: "environment",
		},
		{
			name:    "zero shutdown timeout",
			env:     map[string]string{envShutdownTimeout: "0s"},
			wantErr: envShutdownTimeout,
		},
		{
			name:    "negative read header timeout",
			env:     map[string]string{envHTTPReadHeader: "-1s"},
			wantErr: envHTTPReadHeader,
		},
		{
			name:    "malformed read timeout",
			env:     map[string]string{envHTTPReadTimeout: "15"},
			wantErr: envHTTPReadTimeout,
		},
		{
			name:    "empty write timeout",
			env:     map[string]string{envWriteTimeout: ""},
			wantErr: envWriteTimeout,
		},
		{
			name:    "zero idle timeout",
			env:     map[string]string{envHTTPIdleTimeout: "0s"},
			wantErr: envHTTPIdleTimeout,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := load(mapLookup(test.env))
			if err == nil {
				t.Fatalf("load() error = nil, want error containing %q", test.wantErr)
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("load() error = %q, want it to contain %q", err, test.wantErr)
			}
		})
	}
}

func TestLoadJoinsMultipleErrors(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		envHTTPAddr:        "invalid",
		envShutdownTimeout: "-5s",
		envHTTPReadTimeout: "not-a-duration",
	}

	_, err := load(mapLookup(env))
	if err == nil {
		t.Fatal("load() error = nil, want joined validation errors")
	}
	for _, want := range []string{"HTTPAddr", envShutdownTimeout, envHTTPReadTimeout} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("load() error = %q, want it to contain %q", err, want)
		}
	}
}

func TestLoadReadsProcessEnvironment(t *testing.T) {
	t.Setenv(envHTTPAddr, "127.0.0.1:9091")
	t.Setenv(envEnvironment, "test")
	t.Setenv(envShutdownTimeout, "30s")
	t.Setenv(envHTTPReadHeader, "3s")
	t.Setenv(envHTTPReadTimeout, "10s")
	t.Setenv(envWriteTimeout, "30s")
	t.Setenv(envHTTPIdleTimeout, "45s")

	got, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.HTTPAddr != "127.0.0.1:9091" || got.Environment != "test" {
		t.Fatalf("Load() = %+v, want test values from environment", got)
	}
	if got.ShutdownTimeout != 30*time.Second || got.HTTP.IdleTimeout != 45*time.Second {
		t.Fatalf("Load() durations = %+v, want parsed environment durations", got)
	}
}

func TestValidateReportsAllUnsafeSettings(t *testing.T) {
	t.Parallel()

	cfg := Config{}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil, want errors for zero-value configuration")
	}

	for _, want := range []string{
		"HTTPAddr",
		"environment",
		"ShutdownTimeout",
		"HTTP.ReadHeaderTimeout",
		"HTTP.ReadTimeout",
		"HTTP.WriteTimeout",
		"HTTP.IdleTimeout",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() error = %q, want it to contain %q", err, want)
		}
	}
}
