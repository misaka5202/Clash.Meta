package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// A TURN proxy has to hand the relay an IP peer, so it cannot forward the
// hostname the way VMess or AnyTLS do. Resolving locally ties every turn node
// to the system resolver, which is polluted or unreachable on many networks.
// These servers are reached through the proxy's own relay instead.
var turnRelayDNS = []netip.AddrPort{
	netip.MustParseAddrPort("8.8.8.8:53"),
	netip.MustParseAddrPort("1.1.1.1:53"),
}

const (
	turnDNSCacheTTL       = 300 * time.Second
	turnDNSExchangeTTL    = 10 * time.Second
	turnDNSResolveTimeout = 20 * time.Second
)

type turnDNSEntry struct {
	addr    netip.Addr
	expires time.Time
}

func (t *Turn) cachedAddress(host string) (netip.Addr, bool) {
	t.dnsMu.Lock()
	defer t.dnsMu.Unlock()
	entry, ok := t.dnsCache[host]
	if !ok || time.Now().After(entry.expires) {
		return netip.Addr{}, false
	}
	return entry.addr, true
}

func (t *Turn) storeAddress(host string, addr netip.Addr) {
	t.dnsMu.Lock()
	defer t.dnsMu.Unlock()
	if t.dnsCache == nil {
		t.dnsCache = make(map[string]turnDNSEntry)
	}
	t.dnsCache[host] = turnDNSEntry{addr: addr, expires: time.Now().Add(turnDNSCacheTTL)}
}

func (t *Turn) resolveViaRelay(ctx context.Context, host string) (netip.Addr, error) {
	// The connection being dialed usually carries a dial timeout that a mobile
	// round trip through the relay already eats, so the lookup gets its own
	// budget instead of inheriting that deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), turnDNSResolveTimeout)
	defer cancel()

	query := turnDNSQuery(host)
	var lastErr error
	for _, server := range turnRelayDNS {
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		conn, err := t.dialAddrPort(ctx, server)
		if err != nil {
			lastErr = err
			continue
		}
		addr, exchangeErr := turnDNSExchange(conn, query)
		_ = conn.Close()
		if exchangeErr != nil {
			lastErr = exchangeErr
			continue
		}
		return addr, nil
	}
	if lastErr == nil {
		lastErr = errors.New("turn: no relay dns server configured")
	}
	return netip.Addr{}, lastErr
}

func turnDNSExchange(conn C.Conn, query []byte) (netip.Addr, error) {
	deadlineSetter, ok := conn.(interface{ SetDeadline(time.Time) error })
	if !ok {
		return netip.Addr{}, errors.New("turn: dns connection cannot set deadline")
	}
	_ = deadlineSetter.SetDeadline(time.Now().Add(turnDNSExchangeTTL))
	defer func() {
		_ = deadlineSetter.SetDeadline(time.Time{})
	}()
	if _, err := conn.Write(query); err != nil {
		return netip.Addr{}, fmt.Errorf("turn: dns write error: %w", err)
	}
	lengthBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lengthBuf); err != nil {
		return netip.Addr{}, fmt.Errorf("turn: dns length error: %w", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(lengthBuf))
	if _, err := io.ReadFull(conn, body); err != nil {
		return netip.Addr{}, fmt.Errorf("turn: dns read error: %w", err)
	}
	addrs := turnParseAnswerAddresses(body)
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("turn: dns response carries no address record")
	}
	return addrs[0], nil
}

func turnDNSQuery(host string) []byte {
	var msg []byte
	id := uint16(rand.Intn(1 << 16))
	msg = binary.BigEndian.AppendUint16(msg, id)
	msg = append(msg, 0x01, 0x00) // standard query, recursion desired
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)                     // root label
	msg = binary.BigEndian.AppendUint16(msg, 1) // A
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	copy(out[2:], msg)
	return out
}

func turnParseAnswerAddresses(body []byte) []netip.Addr {
	if len(body) < 12 {
		return nil
	}
	questions := int(binary.BigEndian.Uint16(body[4:6]))
	answers := int(binary.BigEndian.Uint16(body[6:8]))
	offset := 12
	for i := 0; i < questions; i++ {
		offset = turnSkipDNSName(body, offset)
		offset += 4
		if offset > len(body) {
			return nil
		}
	}
	var addrs []netip.Addr
	for i := 0; i < answers && offset+10 <= len(body); i++ {
		offset = turnSkipDNSName(body, offset)
		if offset+10 > len(body) {
			break
		}
		recordType := binary.BigEndian.Uint16(body[offset : offset+2])
		recordLen := int(binary.BigEndian.Uint16(body[offset+8 : offset+10]))
		offset += 10
		if offset+recordLen > len(body) {
			break
		}
		switch {
		case recordType == 1 && recordLen == 4:
			addrs = append(addrs, netip.AddrFrom4([4]byte(body[offset:offset+4])))
		case recordType == 28 && recordLen == 16:
			addrs = append(addrs, netip.AddrFrom16([16]byte(body[offset:offset+16])))
		}
		offset += recordLen
	}
	if len(addrs) == 0 {
		return nil
	}
	preferred := addrs[:0]
	for _, addr := range addrs {
		if addr.Is4() {
			preferred = append(preferred, addr)
		}
	}
	if len(preferred) == 0 {
		return addrs
	}
	return preferred
}

func turnSkipDNSName(body []byte, offset int) int {
	for offset < len(body) {
		if body[offset] == 0 {
			return offset + 1
		}
		if body[offset]&0xc0 == 0xc0 {
			return offset + 2
		}
		offset += int(body[offset]) + 1
	}
	return offset
}

var _ = net.IPv4len
