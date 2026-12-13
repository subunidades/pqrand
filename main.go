// pqrand serves secure random integers over post-quantum mutual TLS.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"pqrand/pqsec"
	pb "pqrand/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const (
	dir  = "certs/"
	addr = "localhost:50051"
)

func issue() error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ca, err := pqsec.NewCA("pqrand-ca")
	if err != nil {
		return err
	}
	if err := ca.SaveCert(dir + "ca.pem"); err != nil {
		return err
	}
	srv, err := ca.IssueServer("localhost")
	if err != nil {
		return err
	}
	cli, err := ca.IssueClient("alice")
	if err != nil {
		return err
	}
	if err := pqsec.Save(srv, dir+"server.pem", dir+"server.key"); err != nil {
		return err
	}
	return pqsec.Save(cli, dir+"client.pem", dir+"client.key")
}

func load(dir, name string) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(dir+name+".pem", dir+name+".key")
	if err != nil {
		return cert, nil, err
	}
	pem, err := os.ReadFile(dir + "ca.pem")
	if err != nil {
		return cert, nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return cert, nil, errors.New("invalid CA file")
	}
	return cert, roots, nil
}

func serve() error {
	src, err := pickSource(os.Getenv("RANDOM_SOURCE"), os.Getenv("RANDOM_ORG_API_KEY"))
	if err != nil {
		return err
	}
	names := os.Getenv("ALLOWED_CLIENTS")
	if names == "" {
		names = "alice"
	}
	allowed := strings.Split(names, ",")
	for i := range allowed {
		allowed[i] = strings.TrimSpace(allowed[i])
	}
	creds, err := serverCreds(dir)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("listening on %s", addr)
	return newServer(creds, src, allowed).Serve(l)
}

// pickSource never falls back: asking for RANDOM.ORG without a key is an error.
func pickSource(name, key string) (source, error) {
	switch name {
	case "", "local":
		return integers, nil
	case "randomorg":
		if key == "" {
			return nil, errors.New("set RANDOM_ORG_API_KEY")
		}
		return newRandomOrg("https://api.random.org/json-rpc/4/invoke", key).integers, nil
	}
	return nil, fmt.Errorf("RANDOM_SOURCE must be local or randomorg, not %q", name)
}

func request() error {
	cert, roots, err := load(dir, "client")
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(
		credentials.NewTLS(pqsec.ClientConfig(cert, roots, "localhost"))))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r, err := pb.NewRandomClient(conn).Integers(ctx, &pb.IntegersRequest{N: 5, Min: 1, Max: 100})
	if err != nil {
		return err
	}
	fmt.Println(r.Data)
	return nil
}

func main() {
	cmds := map[string]func() error{"certs": issue, "server": serve, "client": request}
	if len(os.Args) != 2 || cmds[os.Args[1]] == nil {
		log.Fatal("usage: go run . certs|server|client")
	}
	if err := cmds[os.Args[1]](); err != nil {
		log.Fatal(err)
	}
}
