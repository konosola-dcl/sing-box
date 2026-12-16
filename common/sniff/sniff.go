package sniff

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type (
	StreamSniffer = func(ctx context.Context, metadata *adapter.InboundContext, reader io.Reader) error
	PacketSniffer = func(ctx context.Context, metadata *adapter.InboundContext, packet []byte) error
)

var ErrNeedMoreData = E.New("need more data")

func Skip(metadata *adapter.InboundContext) bool {
	// skip server first protocols
	switch metadata.Destination.Port {
	case 25, 465, 587:
		// SMTP
		return true
	case 143, 993:
		// IMAP
		return true
	case 110, 995:
		// POP3
		return true
	}
	return false
}

func PeekStream(ctx context.Context, metadata *adapter.InboundContext, conn net.Conn, buffers []*buf.Buffer, buffer *buf.Buffer, timeout time.Duration, sniffers ...StreamSniffer) error {
	if timeout == 0 {
		timeout = C.ReadPayloadTimeout
	}
	var sniffError error
	sniffed := false
	// An earlier sniff action may already have read the client's first bytes
	// into buffers. Sniff those before reading again: a client-first protocol
	// such as TLS sends its first flight and then waits for the server, so a
	// read would only time out and the data already read would go unsniffed.
	if !buffersEmpty(buffers) {
		sniffError = sniffStream(ctx, metadata, append(buffers, buffer), sniffers)
		if !errors.Is(sniffError, ErrNeedMoreData) {
			return sniffError
		}
		sniffed = true
	}
	deadline := time.Now().Add(timeout)
	for {
		err := conn.SetReadDeadline(deadline)
		if err != nil {
			return E.Cause(err, "set read deadline")
		}
		_, err = buffer.ReadOnceFrom(conn)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			if sniffed {
				break
			}
			return E.Cause(err, "read payload")
		}
		sniffed = true
		sniffError = sniffStream(ctx, metadata, append(buffers, buffer), sniffers)
		if !errors.Is(sniffError, ErrNeedMoreData) {
			break
		}
	}
	return sniffError
}

func buffersEmpty(buffers []*buf.Buffer) bool {
	for _, buffer := range buffers {
		if !buffer.IsEmpty() {
			return false
		}
	}
	return true
}

// sniffStream runs the sniffers over the bytes in buffers, returning nil on
// the first that recognises them.
func sniffStream(ctx context.Context, metadata *adapter.InboundContext, buffers []*buf.Buffer, sniffers []StreamSniffer) error {
	var sniffError error
	for _, sniffer := range sniffers {
		reader := io.MultiReader(common.Map(buffers, func(it *buf.Buffer) io.Reader {
			return bytes.NewReader(it.Bytes())
		})...)
		err := sniffer(ctx, metadata, reader)
		if err == nil {
			return nil
		}
		sniffError = E.Errors(sniffError, err)
	}
	return sniffError
}

func PeekPacket(ctx context.Context, metadata *adapter.InboundContext, packet []byte, sniffers ...PacketSniffer) error {
	var sniffError []error
	for _, sniffer := range sniffers {
		err := sniffer(ctx, metadata, packet)
		if err == nil {
			return nil
		}
		sniffError = append(sniffError, err)
	}
	return E.Errors(sniffError...)
}
