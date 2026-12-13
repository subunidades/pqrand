package main

import (
	"context"
	"errors"
	"log"
	"slices"

	"pqrand/pqsec"
	pb "pqrand/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// allow admits only the named client certificates.
func allow(names []string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		p, ok := peer.FromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "no peer")
		}
		t, ok := p.AuthInfo.(credentials.TLSInfo)
		if !ok || len(t.State.VerifiedChains) == 0 {
			return nil, status.Error(codes.Unauthenticated, "no verified certificate")
		}
		if !slices.Contains(names, t.State.VerifiedChains[0][0].Subject.CommonName) {
			return nil, status.Error(codes.PermissionDenied, "client not allowed")
		}
		return h(ctx, req)
	}
}

type service struct {
	pb.UnimplementedRandomServer
	source *randomOrg
}

func (s *service) Integers(ctx context.Context, q *pb.IntegersRequest) (*pb.IntegersReply, error) {
	if q.N < 1 || q.N > 100 || q.Min < -1e9 || q.Max > 1e9 || q.Min >= q.Max {
		return nil, status.Error(codes.InvalidArgument, "need 1<=n<=100 and -1e9<=min<max<=1e9")
	}
	data, err := s.source.integers(ctx, q.N, q.Min, q.Max)
	if errors.Is(err, errLimited) {
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	}
	if err != nil {
		log.Printf("upstream: %v", err)
		return nil, status.Error(codes.Unavailable, "random source unavailable")
	}
	return &pb.IntegersReply{Data: data}, nil
}

func newServer(creds credentials.TransportCredentials, src *randomOrg, names []string) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(creds), grpc.UnaryInterceptor(allow(names)))
	pb.RegisterRandomServer(s, &service{source: src})
	return s
}

func serverCreds(dir string) (credentials.TransportCredentials, error) {
	cert, roots, err := load(dir, "server")
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(pqsec.ServerConfig(cert, roots)), nil
}
