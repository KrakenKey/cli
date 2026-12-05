package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	flag "github.com/spf13/pflag"

	"github.com/krakenkey/cli/internal/api"
	"github.com/krakenkey/cli/internal/config"
	"github.com/krakenkey/cli/internal/output"
)

func TestTriBoolFlagForms(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want *bool
	}{
		{"omitted", nil, nil},
		{"bare", []string{"--auto-renew"}, boolPtr(true)},
		{"true", []string{"--auto-renew=true"}, boolPtr(true)},
		{"false", []string{"--auto-renew=false"}, boolPtr(false)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			var f triBoolFlag
			addTriBoolFlag(fs, &f, "auto-renew", "usage")
			wait := fs.Bool("wait", false, "")
			if err := fs.Parse(append(tt.args, "--wait")); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !*wait {
				t.Error("following flag was swallowed as the value")
			}
			switch {
			case tt.want == nil && f.val != nil:
				t.Errorf("got %v, want nil", *f.val)
			case tt.want != nil && (f.val == nil || *f.val != *tt.want):
				t.Errorf("got %v, want %v", f.val, *tt.want)
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

func TestCertRenewNewKeyFlagValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"key-type without new-key", []string{"renew", "42", "--wait", "--key-type", "rsa-3072"}, "--key-type is only used with --new-key"},
		{"key-out without new-key", []string{"renew", "42", "--wait", "--key-out", "x.key"}, "--key-out is only used with --new-key"},
		{"csr-out without new-key", []string{"renew", "42", "--csr-out", "x.csr"}, "--csr-out is only used with --new-key"},
		{"new-key without wait", []string{"renew", "42", "--new-key"}, "--new-key needs --wait"},
		{"bad key type", []string{"renew", "42", "--new-key", "--wait", "--key-type", "rsa-1024"}, `unsupported key type "rsa-1024"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The API URL is unreachable: validation must fail before any request.
			client := api.NewClient("http://127.0.0.1:1", "kk_test", "v0.0.0", "linux", "amd64")
			printer := output.NewWithWriters("text", true, io.Discard, io.Discard)
			err := runCert(context.Background(), client, printer, &config.Config{}, tt.args)
			var cfgErr *api.ErrConfig
			if !errors.As(err, &cfgErr) {
				t.Fatalf("err = %v (%T), want *api.ErrConfig", err, err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
