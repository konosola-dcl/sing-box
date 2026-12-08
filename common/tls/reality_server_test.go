//go:build with_utls

package tls

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// clientHello returns the bytes of a real TLS ClientHello for serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	clientConn, captureConn := net.Pipe()
	defer clientConn.Close()
	defer captureConn.Close()
	go tls.Client(clientConn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
	require.NoError(t, captureConn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 64*1024)
	n, err := captureConn.Read(buf)
	require.NoError(t, err)
	return buf[:n]
}

// fallbackDownloadTime sends a ClientHello whose SNI the Reality server does
// not serve, so the server relays the connection to the handshake server, and
// returns how long the client takes to receive size bytes from it.
func fallbackDownloadTime(t *testing.T, size int, limit *option.InboundRealityLimitFallbackOptions) time.Duration {
	t.Helper()

	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err != nil {
			return
		}
		// Drain the rest of the ClientHello and stay open until the client
		// has its data: closing with unread data would reset the connection.
		go io.Copy(io.Discard, conn)
		conn.Write(make([]byte, size))
		<-done
	}()

	serverConfig, err := NewRealityServer(context.Background(), nil, option.InboundTLSOptions{
		Enabled:    true,
		ServerName: "www.example.com",
		Reality: &option.InboundRealityOptions{
			Enabled: true,
			Handshake: option.InboundRealityHandshakeOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: uint16(target.Addr().(*net.TCPAddr).Port),
				},
			},
			PrivateKey:            base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			ShortID:               []string{"0123456789abcdef"},
			LimitFallbackDownload: limit,
		},
	})
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		serverConfig.(*RealityServerConfig).ServerHandshake(context.Background(), conn)
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))

	hello := clientHello(t, "relay.example.org")
	start := time.Now()
	_, err = conn.Write(hello)
	require.NoError(t, err)
	// Read exactly size bytes: the server keeps the client connection open
	// after the handshake server closes, until the client closes it.
	_, err = io.ReadFull(conn, make([]byte, size))
	require.NoError(t, err)
	return time.Since(start)
}

func TestRealityFallbackDownloadLimit(t *testing.T) {
	t.Parallel()
	const size = 128 * 1024

	// 32 KiB/s. The first read (up to 16 KiB) is not limited and the bucket
	// starts full (32 KiB), so the remaining 80 KiB or more take at least
	// 2.5 seconds.
	limited := fallbackDownloadTime(t, size, &option.InboundRealityLimitFallbackOptions{BytesPerSec: 32 * 1024})
	require.Greater(t, limited, 1500*time.Millisecond, "the fallback download was not rate-limited")

	unlimited := fallbackDownloadTime(t, size, nil)
	require.Less(t, unlimited, time.Second, "an unlimited fallback download should be fast")
}

func TestRealityLimitFallbackOptions(t *testing.T) {
	t.Parallel()
	require.Zero(t, realityLimitFallback(nil))
	limit := realityLimitFallback(&option.InboundRealityLimitFallbackOptions{
		AfterBytes:       1,
		BytesPerSec:      2,
		BurstBytesPerSec: 3,
	})
	require.EqualValues(t, 1, limit.AfterBytes)
	require.EqualValues(t, 2, limit.BytesPerSec)
	require.EqualValues(t, 3, limit.BurstBytesPerSec)
}
