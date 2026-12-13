package pqsec

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"
)

const accepted = 0x01

// Client secures conn as the initiating side. It returns only after the
// server has accepted this client. On error, conn is closed.
func Client(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	return secure(ctx, tls.Client(conn, cfg), func(c *tls.Conn) error {
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		if b[0] != accepted {
			return errors.New("pqsec: bad confirmation")
		}
		return nil
	})
}

// Server secures conn as the responding side. On error, conn is closed.
func Server(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	return secure(ctx, tls.Server(conn, cfg), func(c *tls.Conn) error {
		_, err := c.Write([]byte{accepted})
		return err
	})
}

// Peer returns the verified certificate name of the other side.
func Peer(c *tls.Conn) string {
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	return certs[0].Subject.CommonName
}

func secure(ctx context.Context, c *tls.Conn, confirm func(*tls.Conn) error) (*tls.Conn, error) {
	// Cancelling ctx unblocks any pending read or write.
	stop := context.AfterFunc(ctx, func() { c.NetConn().SetDeadline(time.Unix(1, 0)) })
	err := c.HandshakeContext(ctx)
	if err == nil {
		err = confirm(c)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.NetConn().Close()
		return nil, err
	}
	return c, nil
}
