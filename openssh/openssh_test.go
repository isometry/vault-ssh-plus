package openssh

import (
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   Extensions
		user   string
	}{
		{"defaults", "user alice\nforwardagent no\nforwardx11 no\nforwardx11trusted no\nrequesttty auto\n", Extensions{}, "alice"},
		{"forwardagent yes", "forwardagent yes\n", Extensions{AgentForwarding: true}, ""},
		{"forwardagent socket path", "forwardagent /run/user/1000/agent.sock\n", Extensions{AgentForwarding: true}, ""},
		{"forwardx11", "forwardx11 yes\n", Extensions{X11Forwarding: true}, ""},
		// Debian's ssh_config sets ForwardX11Trusted yes by default
		{"forwardx11trusted alone", "forwardx11 no\nforwardx11trusted yes\n", Extensions{}, ""},
		{"localforward", "localforward 8080 localhost:80\n", Extensions{PortForwarding: true}, ""},
		{"no tty", "requesttty false\n", Extensions{NoPTY: true}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c Client
			c.parseConfig(strings.NewReader(tt.config))
			if c.Extensions != tt.want {
				t.Errorf("extensions = %+v, want %+v", c.Extensions, tt.want)
			}
			if c.User != tt.user {
				t.Errorf("user = %q, want %q", c.User, tt.user)
			}
		})
	}
}
