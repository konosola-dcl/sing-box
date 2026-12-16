package sniff_test

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
)

// startTLSClient starts a TLS handshake for serverName on one end of a pipe
// and returns the other end. The client sends its ClientHello and then waits
// for the server, which never answers.
func startTLSClient(t *testing.T, serverName string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	go tls.Client(client, &tls.Config{ServerName: serverName}).Handshake()
	return server
}

// A sniff action that does not recognise the first bytes keeps them in a
// buffer; a later sniff action must sniff that buffer instead of waiting for
// more data the client will not send.
func TestPeekStreamSniffsEarlierBuffers(t *testing.T) {
	t.Parallel()
	conn := startTLSClient(t, "geolocation.googleapis.com")
	var metadata adapter.InboundContext

	first := buf.NewPacket()
	defer first.Release()
	err := sniff.PeekStream(context.Background(), &metadata, conn, nil, first, time.Second, sniff.BitTorrent)
	require.Error(t, err)
	require.False(t, first.IsEmpty())
	require.Empty(t, metadata.Protocol)

	second := buf.NewPacket()
	defer second.Release()
	start := time.Now()
	err = sniff.PeekStream(context.Background(), &metadata, conn, []*buf.Buffer{first}, second, time.Second, sniff.TLSClientHello)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 500*time.Millisecond)
	require.Equal(t, C.ProtocolTLS, metadata.Protocol)
	require.Equal(t, "geolocation.googleapis.com", metadata.Domain)
	require.True(t, second.IsEmpty())
}

// When the earlier buffers hold only part of a ClientHello, PeekStream reads
// the rest from the connection.
func TestPeekStreamReadsAfterIncompleteBuffers(t *testing.T) {
	t.Parallel()
	conn := startTLSClient(t, "example.com")
	hello := buf.NewPacket()
	defer hello.Release()
	_, err := hello.ReadOnceFrom(conn)
	require.NoError(t, err)
	require.Greater(t, hello.Len(), 10)

	// Split the ClientHello: the first 10 bytes as an earlier buffer, the
	// rest written to the connection afterwards.
	head := buf.As(hello.To(10))
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	go client.Write(hello.From(10))

	var metadata adapter.InboundContext
	rest := buf.NewPacket()
	defer rest.Release()
	err = sniff.PeekStream(context.Background(), &metadata, server, []*buf.Buffer{head}, rest, time.Second, sniff.TLSClientHello)
	require.NoError(t, err)
	require.Equal(t, "example.com", metadata.Domain)
	require.False(t, rest.IsEmpty())
}

// Earlier buffers that a sniffer rejects outright end the sniff without
// reading from the connection.
func TestPeekStreamRejectsEarlierBuffersWithoutRead(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	var metadata adapter.InboundContext
	rest := buf.NewPacket()
	defer rest.Release()
	start := time.Now()
	err := sniff.PeekStream(context.Background(), &metadata, server, []*buf.Buffer{buf.As([]byte("not bittorrent"))}, rest, time.Second, sniff.BitTorrent)
	require.Error(t, err)
	require.NotErrorIs(t, err, sniff.ErrNeedMoreData)
	require.Less(t, time.Since(start), 500*time.Millisecond)
	require.True(t, rest.IsEmpty())
}
