package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"pqrand/pqsec"
	pb "pqrand/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// End to end over real TLS.
func TestService(t *testing.T) {
	ca, _ := pqsec.NewCA("ca")
	srv, _ := ca.IssueServer("localhost")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(credentials.NewTLS(pqsec.ServerConfig(srv, ca.Pool())), integers, []string{"alice"})
	go s.Serve(l)
	defer s.Stop()

	for _, tc := range []struct {
		who  string
		n    int32
		want codes.Code
	}{
		{"eve", 2, codes.PermissionDenied},
		{"alice", 0, codes.InvalidArgument},
		{"alice", 2, codes.OK},
	} {
		c, _ := ca.IssueClient(tc.who)
		conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(
			credentials.NewTLS(pqsec.ClientConfig(c, ca.Pool(), "localhost"))))
		if err != nil {
			t.Fatal(err)
		}
		r, err := pb.NewRandomClient(conn).Integers(context.Background(), &pb.IntegersRequest{N: tc.n, Min: 1, Max: 9})
		if got := status.Code(err); got != tc.want {
			t.Errorf("%s n=%d: got %v, want %v (%v)", tc.who, tc.n, got, tc.want, err)
		}
		for _, v := range r.GetData() {
			if v < 1 || v > 9 {
				t.Errorf("out of range: %d", v)
			}
		}
		if tc.want == codes.OK && len(r.GetData()) != 2 {
			t.Errorf("got %d values", len(r.GetData()))
		}
		conn.Close()
	}
}

func TestRandomOrgSource(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"result":{"random":{"data":[4,2]},"advisoryDelay":0}}`)
	}))
	defer fake.Close()
	src := newRandomOrg(fake.URL, "k")
	got, err := src.integers(context.Background(), 2, 1, 9)
	if err != nil || !slices.Equal(got, []int32{4, 2}) {
		t.Fatal(got, err)
	}
	if _, err := src.integers(context.Background(), 2, 1, 9); err != errLimited {
		t.Fatal("want rate limit, got", err)
	}
	if _, err := pickSource("randomorg", ""); err == nil {
		t.Fatal("missing key accepted")
	}
}
