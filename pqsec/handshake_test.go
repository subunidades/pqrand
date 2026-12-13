package pqsec

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestGeneralHandshake(t *testing.T) {
	ca, _ := NewCA("ca")
	other, _ := NewCA("other")
	srv, _ := ca.IssueServer("localhost")
	good, _ := ca.IssueClient("alice")
	bad, _ := other.IssueClient("mallory")

	for _, tc := range []struct {
		name string
		ok   bool
	}{{"alice", true}, {"mallory", false}} {
		cert := good
		if !tc.ok {
			cert = bad
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		peer := make(chan string, 1)
		go func() {
			raw, err := l.Accept()
			if err != nil {
				peer <- ""
				return
			}
			c, err := Server(ctx, raw, ServerConfig(srv, ca.Pool()))
			if err != nil {
				peer <- ""
				return
			}
			defer c.Close()
			peer <- Peer(c)
		}()
		raw, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := Client(ctx, raw, ClientConfig(cert, ca.Pool(), "localhost"))
		if (err == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err == nil {
			defer c.Close()
		}
		if got := <-peer; (got == "alice") != tc.ok {
			t.Fatalf("%s: server saw %q", tc.name, got)
		}
	}
}

func TestHandshakeTimeout(t *testing.T) {
	ca, _ := NewCA("ca")
	cli, _ := ca.IssueClient("alice")
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Client(ctx, a, ClientConfig(cli, ca.Pool(), "localhost")); err == nil {
		t.Fatal("expected timeout")
	}
}
