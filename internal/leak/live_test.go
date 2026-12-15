//go:build live

package leak

import (
	"context"
	"testing"
	"time"
)

// TestLive contacts the real providers. Run it by hand:
//
//	go test -tags live -run TestLive ./internal/leak
func TestLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep, err := Run(ctx, Options{
		Tests: []string{TestIP, TestDNS},
		IP:    &Ifconfig{},
		DNS:   &Ipleak{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("egress: %+v", rep.Egress)
	t.Logf("dns: %+v", rep.DNS)
	t.Logf("findings: %+v", rep.Findings)
}
