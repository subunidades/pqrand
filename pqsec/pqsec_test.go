package pqsec

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

func handshake(t *testing.T, s, c *tls.Config) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		raw, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		conn := tls.Server(raw, s)
		defer conn.Close()
		_, err = conn.Write([]byte("ok"))
		done <- err
	}()
	conn, err := tls.Dial("tcp", l.Addr().String(), c)
	if err == nil {
		defer conn.Close()
		_, err = io.ReadFull(conn, make([]byte, 2))
		if got := conn.ConnectionState().CurveID; got != tls.SecP384r1MLKEM1024 {
			t.Errorf("curve %v", got)
		}
	}
	if serr := <-done; serr != nil {
		return serr
	}
	return err
}

func TestMutualTLS(t *testing.T) {
	ca, err := NewCA("good")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewCA("other")
	srv, _ := ca.IssueServer("localhost")
	cli, _ := ca.IssueClient("alice")
	bad, _ := other.IssueClient("mallory")
	s := ServerConfig(srv, ca.Pool())

	if err := handshake(t, s, ClientConfig(cli, ca.Pool(), "localhost")); err != nil {
		t.Fatalf("valid client: %v", err)
	}
	if handshake(t, s, ClientConfig(bad, ca.Pool(), "localhost")) == nil {
		t.Fatal("untrusted client accepted")
	}
	if handshake(t, s, ClientConfig(tls.Certificate{}, ca.Pool(), "localhost")) == nil {
		t.Fatal("client without certificate accepted")
	}
	if handshake(t, s, ClientConfig(cli, ca.Pool(), "wrong.example")) == nil {
		t.Fatal("wrong server name accepted")
	}
}

func TestSaveLoad(t *testing.T) {
	ca, _ := NewCA("ca")
	c, _ := ca.IssueClient("alice")
	d := t.TempDir()
	if err := Save(c, d+"/c.pem", d+"/k.pem"); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(d+"/c.pem", d+"/k.pem"); err != nil {
		t.Fatal(err)
	}
}
