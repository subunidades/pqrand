# pqrand

RANDOM.ORG integers over gRPC with post-quantum mutual TLS (Go 1.27+).
Only the client-to-service link uses `pqsec`; the call to RANDOM.ORG uses ordinary HTTPS.

    go mod tidy
    go run . certs                              # once
    RANDOM_ORG_API_KEY=your-key go run . server
    go run . client                             # another terminal

- `ALLOWED_CLIENTS` is a comma-separated list of certificate names (default `alice`).
- At most one upstream request per second and 500 per 24 hours, reset on restart.
- Certificates last 24 hours: delete `certs/`, reissue and restart.
- The server listens on localhost only.

Regenerate `proto/` after editing `random.proto`:

    protoc --go_out=. --go_opt=module=pqrand --go-grpc_out=. --go-grpc_opt=module=pqrand random.proto
