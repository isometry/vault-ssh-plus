package signer

import (
	"reflect"
	"testing"
)

func TestSplitDestination(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantOpts []string
		wantRest []string
	}{
		{"host only", []string{"host"}, []string{}, []string{"host"}},
		{"command flags stay in rest", []string{"host", "cmd", "--path", "/data"}, []string{}, []string{"host", "cmd", "--path", "/data"}},
		{"ssh value flag", []string{"-l", "bob", "host", "id"}, []string{"-l", "bob"}, []string{"host", "id"}},
		{"ssh attached value", []string{"-p22", "host"}, []string{"-p22"}, []string{"host"}},
		{"cluster ending in value flag", []string{"-Nfp", "22", "host"}, []string{"-Nfp", "22"}, []string{"host"}},
		{"cluster of booleans", []string{"-vvv", "-A", "host", "id"}, []string{"-vvv", "-A"}, []string{"host", "id"}},
		{"long flag with value", []string{"--ttl", "60", "host"}, []string{"--ttl", "60"}, []string{"host"}},
		{"long flag with equals", []string{"--ttl=60", "host"}, []string{"--ttl=60"}, []string{"host"}},
		{"long bool flag", []string{"--no-pty", "host"}, []string{"--no-pty"}, []string{"host"}},
		{"double dash", []string{"-v", "--", "host"}, []string{"-v"}, []string{"--", "host"}},
		{"no destination", []string{"-v"}, []string{"-v"}, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, rest := splitDestination(tt.args)
			if !reflect.DeepEqual(opts, tt.wantOpts) || !reflect.DeepEqual(rest, tt.wantRest) {
				t.Errorf("splitDestination(%q) = %q, %q; want %q, %q", tt.args, opts, rest, tt.wantOpts, tt.wantRest)
			}
		})
	}
}

// The remote command must reach ssh untouched, even if it looks like our flags.
func TestParseArgsLeavesRemoteCommandAlone(t *testing.T) {
	t.Setenv("VAULT_SSH_MODE", "issue")
	t.Setenv("VAULT_SSH_PATH", "ssh")

	var c Client
	args := []string{"--ttl", "60", "-l", "bob", "host", "mycmd", "--path", "/data", "-P", "x"}
	rest, err := ParseArgs(&c, args)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"-l", "bob", "host", "mycmd", "--path", "/data", "-P", "x"}
	if !reflect.DeepEqual(rest, want) {
		t.Errorf("remaining args = %q, want %q", rest, want)
	}
	if c.Options.TTL != 60 {
		t.Errorf("ttl = %d, want 60", c.Options.TTL)
	}
	if c.Options.Path != "ssh" {
		t.Errorf("path = %q, want default %q", c.Options.Path, "ssh")
	}
}
