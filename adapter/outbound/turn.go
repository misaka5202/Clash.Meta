package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// TURN wire format constants (RFC 5389, RFC 5766/8656, RFC 6062).
const (
	turnMagicCookie = 0x2112A442
	turnHeaderSize  = 20
	turnMaxMessage  = 65535
	turnChannelBase = 0x4000
)

// STUN attribute types.
const (
	turnAttrUsername           uint16 = 0x0006
	turnAttrMessageIntegrity   uint16 = 0x0008
	turnAttrErrorCode          uint16 = 0x0009
	turnAttrChannelNumber      uint16 = 0x0010 // RFC 5766 codepoint
	turnAttrChannelNumberNew   uint16 = 0x000C // RFC 8656 codepoint
	turnAttrXORPeerAddress     uint16 = 0x0012
	turnAttrData               uint16 = 0x0013
	turnAttrRealm              uint16 = 0x0014
	turnAttrNonce              uint16 = 0x0015
	turnAttrRequestedTransport uint16 = 0x0019
	turnAttrConnectionID       uint16 = 0x002A
	turnAttrXORRelayedAddress  uint16 = 0x002C // RFC 5766 codepoint
	turnAttrXORRelayedNew      uint16 = 0x0016 // RFC 8656 codepoint
)

// TURN/STUN method message types: request = method, success = method|0x0100,
// error = method|0x0110, indication = method|0x0010.
const (
	turnMsgAllocateRequest         uint16 = 0x0003
	turnMsgAllocateSuccessResponse uint16 = 0x0103
	turnMsgCreatePermissionRequest uint16 = 0x0008
	turnMsgCreatePermissionSuccess uint16 = 0x0108
	turnMsgChannelBindRequest      uint16 = 0x0009
	turnMsgChannelBindSuccess      uint16 = 0x0109
	turnMsgConnectRequest          uint16 = 0x000A
	turnMsgConnectSuccess          uint16 = 0x010A
	turnMsgConnectionBindRequest   uint16 = 0x000B
	turnMsgConnectionBindSuccess   uint16 = 0x010B
	turnMsgSendIndication          uint16 = 0x0016
	turnMsgDataIndication          uint16 = 0x0017
	turnRequestTimeout                    = 10 * time.Second
)

// Turn is a TURN outbound proxy adapter. It speaks long-term credential TURN
// over a TCP control connection; UDP traffic is carried in Send/Data
// indications, TCP traffic uses RFC 6062 Connect + ConnectionBind.
type Turn struct {
	*Base
	option *TurnOption
	user   string
	pass   string
	dialer C.Dialer

	dnsMu    sync.Mutex
	dnsCache map[string]turnDNSEntry
}

// TurnOption is parsed from a FlClash `type: turn` outbound entry.
type TurnOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	Username string `proxy:"username,omitempty"`
	Password string `proxy:"password,omitempty"`
	UDP      bool   `proxy:"udp,omitempty"`
}

// DialContext implements C.ProxyAdapter
func (t *Turn) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	addrPort := metadata.AddrPort()
	if !addrPort.Addr().IsValid() {
		return nil, fmt.Errorf("%s invalid target address", t.addr)
	}
	return t.dialAddrPort(ctx, addrPort)
}

// ResolveUDP resolves hostnames through the relay so a turn node does not
// depend on the local resolver. DialContext calls it directly; the adapter
// interface stays the same on trees that do not expose it.
func (t *Turn) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Host == "" {
		return nil
	}
	if addr, parseErr := netip.ParseAddr(metadata.Host); parseErr == nil {
		metadata.DstIP = addr.Unmap()
		return nil
	}
	if addr, ok := t.cachedAddress(metadata.Host); ok {
		metadata.DstIP = addr
		return nil
	}
	addr, err := t.resolveViaRelay(ctx, metadata.Host)
	if err != nil {
		log.Warnln("%s relay dns for %s failed: %s", t.addr, metadata.Host, err.Error())
		return t.Base.ResolveUDP(ctx, metadata)
	}
	t.storeAddress(metadata.Host, addr)
	metadata.DstIP = addr
	return nil
}

func (t *Turn) dialAddrPort(ctx context.Context, addrPort netip.AddrPort) (_ C.Conn, err error) {
	ctrl, err := t.dialer.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", t.addr, err)
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(ctrl)
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, ctrl)
		defer done(&err)
	}

	control := newTurnBufferedConn(ctrl)
	auth, _, err := t.allocate(control, 6)
	if err != nil {
		return nil, err
	}

	if _, err = turnRequest(control, auth, turnMsgCreatePermissionRequest,
		turnPeerAttrs(addrPort.Addr(), 0), turnMsgCreatePermissionSuccess); err != nil {
		return nil, err
	}

	// RFC 6062: Connect creates a server-side TCP connection to the peer and
	// returns a CONNECTION-ID; a second TCP connection is bound to it with
	// ConnectionBind, then carries the raw TCP stream (same flow as the
	// Cloudflare turnConn reference).
	connectResp, connectErr := turnRequest(control, auth, turnMsgConnectRequest,
		turnPeerAttrs(addrPort.Addr(), addrPort.Port()), turnMsgConnectSuccess)
	if connectErr == nil {
		connID := connectResp.Attrs[turnAttrConnectionID]
		if len(connID) > 0 {
			dataConn, dialErr := t.dialer.DialContext(ctx, "tcp", t.addr)
			if dialErr != nil {
				return nil, fmt.Errorf("%s connect error: %w", t.addr, dialErr)
			}
			defer func(c net.Conn) {
				safeConnClose(c, err)
			}(dataConn)
			if ctx.Done() != nil {
				doneData := N.SetupContextForConn(ctx, dataConn)
				defer doneData(&err)
			}
			data := newTurnBufferedConn(dataConn)
			_, err = turnRequest(data, auth, turnMsgConnectionBindRequest,
				func([12]byte) [][]byte {
					return [][]byte{turnTLV(turnAttrConnectionID, connID)}
				}, turnMsgConnectionBindSuccess)
			if err != nil {
				return nil, err
			}
			stream := &turnStreamConn{turnBufferedConn: data, ctrl: ctrl}
			return NewConn(stream, t), nil
		}
	}

	// Fallback for servers implementing only RFC 5766 TCP allocations: bind a
	// channel and multiplex the TCP stream in ChannelData frames.
	channel := uint16(turnChannelBase + 1)
	_, err = turnRequest(control, auth, turnMsgChannelBindRequest,
		func(id [12]byte) [][]byte {
			return [][]byte{
				turnTLV(turnAttrChannelNumber, []byte{byte(channel >> 8), byte(channel)}),
				turnTLV(turnAttrXORPeerAddress, xorTurnAddress(addrPort.Addr(), addrPort.Port(), id)),
			}
		}, turnMsgChannelBindSuccess)
	if err != nil {
		if connectErr != nil {
			return nil, connectErr
		}
		return nil, errors.New("turn: allocate response missing CONNECTION-ID")
	}
	stream := &turnStreamConn{turnBufferedConn: control, channel: channel}
	return NewConn(stream, t), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (t *Turn) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	c, err := t.dialer.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", t.addr, err)
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}

	buffered := newTurnBufferedConn(c)
	auth, _, err := t.allocate(buffered, 17)
	if err != nil {
		return nil, err
	}

	session := newTurnSession(buffered, auth)
	return NewPacketConn(&turnPacketConn{turnSession: session}, t), nil
}

// ProxyInfo implements C.ProxyAdapter
func (t *Turn) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func NewTurn(option TurnOption) (*Turn, error) {
	if option.Server == "" || option.Port <= 0 || option.Port > 0xffff {
		return nil, fmt.Errorf("turn %s requires a valid server and port", option.Name)
	}

	outbound := &Turn{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Turn,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
		user:   option.Username,
		pass:   option.Password,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

// allocate performs the Allocate transaction including the long-term
// credential challenge, and returns the reusable signing state.
func (t *Turn) allocate(c *turnBufferedConn, transport byte) (*turnAuth, *turnMessage, error) {
	transportAttr := turnTLV(turnAttrRequestedTransport, []byte{transport, 0, 0, 0})
	req := newTurnMessage(turnMsgAllocateRequest, newTurnTxID(), transportAttr)
	if _, err := c.conn.Write(req); err != nil {
		return nil, nil, fmt.Errorf("turn: allocate write error: %w", err)
	}
	resp, err := c.readSTUN()
	if err != nil {
		return nil, nil, fmt.Errorf("turn: allocate read error: %w", err)
	}

	var auth *turnAuth
	if isTurnError(resp, 401) {
		realm := string(resp.Attrs[turnAttrRealm])
		nonce := resp.Attrs[turnAttrNonce]
		key := turnLongTermKey(t.user, realm, t.pass)
		auth = &turnAuth{
			key: key,
			attrs: [][]byte{
				turnTLV(turnAttrUsername, []byte(t.user)),
				turnTLV(turnAttrRealm, []byte(realm)),
				turnTLV(turnAttrNonce, nonce),
			},
		}
		signed := append([][]byte{transportAttr}, auth.attrs...)
		req = turnAddIntegrity(newTurnMessage(turnMsgAllocateRequest, newTurnTxID(), signed...), key)
		if _, err = c.conn.Write(req); err != nil {
			return nil, nil, fmt.Errorf("turn: authenticated allocate write error: %w", err)
		}
		if resp, err = c.readSTUN(); err != nil {
			return nil, nil, fmt.Errorf("turn: authenticated allocate read error: %w", err)
		}
	}
	if !isTurnSuccess(resp, turnMsgAllocateSuccessResponse) {
		return nil, nil, fmt.Errorf("turn: allocate failed: %s", turnErrorText(resp))
	}
	if auth == nil {
		auth = &turnAuth{}
	}
	return auth, resp, nil
}

// turnAuth holds the long-term credential key and the attributes that must
// accompany every subsequent authenticated request.
type turnAuth struct {
	key   []byte
	attrs [][]byte
}

func (a *turnAuth) sign(msgType uint16, extras func(id [12]byte) [][]byte) ([]byte, [12]byte) {
	id := newTurnTxID()
	var parts [][]byte
	if extras != nil {
		parts = extras(id)
	}
	parts = append(parts, a.attrs...)
	msg := newTurnMessage(msgType, id, parts...)
	if len(a.key) > 0 {
		msg = turnAddIntegrity(msg, a.key)
	}
	return msg, id
}

func turnRequest(c *turnBufferedConn, auth *turnAuth, msgType uint16, extras func(id [12]byte) [][]byte, want uint16) (*turnMessage, error) {
	msg, id := auth.sign(msgType, extras)
	if _, err := c.conn.Write(msg); err != nil {
		return nil, fmt.Errorf("turn: request write error: %w", err)
	}
	for {
		resp, err := c.readSTUN()
		if err != nil {
			return nil, fmt.Errorf("turn: response read error: %w", err)
		}
		if resp.ID != id {
			continue
		}
		if resp.Type != want {
			return nil, fmt.Errorf("turn: unexpected response 0x%04x (want 0x%04x): %s", resp.Type, want, turnErrorText(resp))
		}
		return resp, nil
	}
}

func turnPeerAttrs(addr netip.Addr, port uint16) func([12]byte) [][]byte {
	return func(id [12]byte) [][]byte {
		return [][]byte{turnTLV(turnAttrXORPeerAddress, xorTurnAddress(addr, port, id))}
	}
}

// turnMessage is a decoded STUN message. Attribute values point into the
// buffer returned by turnBufferedConn.readExact, which stays valid because
// the buffer is only advanced, never overwritten in place.
type turnMessage struct {
	Type  uint16
	ID    [12]byte
	Attrs map[uint16][]byte
}

func newTurnMessage(msgType uint16, id [12]byte, attrs ...[]byte) []byte {
	var body []byte
	for _, attr := range attrs {
		body = append(body, attr...)
	}
	b := make([]byte, turnHeaderSize+len(body))
	binary.BigEndian.PutUint16(b[0:2], msgType)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(b[4:8], turnMagicCookie)
	copy(b[8:20], id[:])
	copy(b[20:], body)
	return b
}

func parseTurnMessage(raw []byte) (*turnMessage, error) {
	if len(raw) < turnHeaderSize {
		return nil, errors.New("turn: short STUN message")
	}
	if binary.BigEndian.Uint32(raw[4:8]) != turnMagicCookie {
		return nil, errors.New("turn: invalid STUN magic cookie")
	}
	end := turnHeaderSize + int(binary.BigEndian.Uint16(raw[2:4]))
	if end > len(raw) {
		return nil, errors.New("turn: truncated STUN message")
	}
	msg := &turnMessage{
		Type:  binary.BigEndian.Uint16(raw[0:2]),
		Attrs: make(map[uint16][]byte),
	}
	copy(msg.ID[:], raw[8:20])
	for off := turnHeaderSize; off+4 <= end; {
		attrType := binary.BigEndian.Uint16(raw[off : off+2])
		length := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		if off+4+length > end {
			return nil, errors.New("turn: invalid STUN attribute length")
		}
		msg.Attrs[attrType] = raw[off+4 : off+4+length]
		off += 4 + ((length + 3) &^ 3)
	}
	return msg, nil
}

func turnTLV(attrType uint16, value []byte) []byte {
	b := make([]byte, 4+((len(value)+3)&^3))
	binary.BigEndian.PutUint16(b[0:2], attrType)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(value)))
	copy(b[4:], value)
	return b
}

func turnAddIntegrity(msg []byte, key []byte) []byte {
	binary.BigEndian.PutUint16(msg[2:4], binary.BigEndian.Uint16(msg[2:4])+4+sha1.Size)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg)
	attr := make([]byte, 4+sha1.Size)
	binary.BigEndian.PutUint16(attr[0:2], turnAttrMessageIntegrity)
	binary.BigEndian.PutUint16(attr[2:4], sha1.Size)
	copy(attr[4:], mac.Sum(nil))
	return append(msg, attr...)
}

func turnLongTermKey(user, realm, pass string) []byte {
	sum := md5.Sum([]byte(user + ":" + realm + ":" + pass))
	return sum[:]
}

func newTurnTxID() [12]byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return id
}

func xorTurnAddress(addr netip.Addr, port uint16, id [12]byte) []byte {
	xorPort := port ^ 0x2112
	if addr.Is4() {
		ip := addr.As4()
		b := make([]byte, 8)
		b[1] = 0x01
		binary.BigEndian.PutUint16(b[2:4], xorPort)
		for i := 0; i < 4; i++ {
			b[4+i] = ip[i] ^ []byte{0x21, 0x12, 0xA4, 0x42}[i]
		}
		return b
	}
	key := turnXORKey(id)
	ip := addr.As16()
	b := make([]byte, 20)
	b[1] = 0x02
	binary.BigEndian.PutUint16(b[2:4], xorPort)
	for i := 0; i < 16; i++ {
		b[4+i] = ip[i] ^ key[i]
	}
	return b
}

func parseXORTurnAddress(value []byte, id [12]byte) (netip.Addr, uint16, error) {
	if len(value) < 4 {
		return netip.Addr{}, 0, errors.New("turn: short XOR address")
	}
	port := binary.BigEndian.Uint16(value[2:4]) ^ 0x2112
	cookie := []byte{0x21, 0x12, 0xA4, 0x42}
	switch value[1] {
	case 0x01:
		if len(value) < 8 {
			return netip.Addr{}, 0, errors.New("turn: short IPv4 XOR address")
		}
		var ip [4]byte
		for i := 0; i < 4; i++ {
			ip[i] = value[4+i] ^ cookie[i]
		}
		return netip.AddrFrom4(ip), port, nil
	case 0x02:
		if len(value) < 20 {
			return netip.Addr{}, 0, errors.New("turn: short IPv6 XOR address")
		}
		key := turnXORKey(id)
		var ip [16]byte
		for i := 0; i < 16; i++ {
			ip[i] = value[4+i] ^ key[i]
		}
		return netip.AddrFrom16(ip), port, nil
	}
	return netip.Addr{}, 0, errors.New("turn: unsupported XOR address family")
}

func turnXORKey(id [12]byte) []byte {
	key := make([]byte, 16)
	binary.BigEndian.PutUint32(key[0:4], turnMagicCookie)
	copy(key[4:], id[:])
	return key
}

func turnErrorCode(value []byte) int {
	if len(value) < 4 {
		return 0
	}
	return int(value[2]&0x07)*100 + int(value[3])
}

func isTurnError(msg *turnMessage, code int) bool {
	return msg.Type == turnMsgAllocateSuccessResponse+0x0010 && turnErrorCode(msg.Attrs[turnAttrErrorCode]) == code
}

func isTurnSuccess(msg *turnMessage, want uint16) bool {
	// Some servers answer Allocate with the Binding success type; accept both.
	if want == turnMsgAllocateSuccessResponse && msg.Type == 0x0101 {
		return true
	}
	return msg.Type == want
}

func turnErrorText(msg *turnMessage) string {
	if code := turnErrorCode(msg.Attrs[turnAttrErrorCode]); code != 0 {
		reason := msg.Attrs[turnAttrErrorCode]
		if len(reason) > 4 {
			reason = reason[4:]
		}
		return fmt.Sprintf("error %d %s", code, reason)
	}
	return fmt.Sprintf("type 0x%04x", msg.Type)
}

// turnBufferedConn reads STUN messages and framed payloads from one TCP
// connection while preserving bytes that arrive after the current message.
type turnBufferedConn struct {
	conn net.Conn
	buf  []byte
}

func newTurnBufferedConn(c net.Conn) *turnBufferedConn {
	return &turnBufferedConn{conn: c}
}

func (b *turnBufferedConn) fill(n int) error {
	for len(b.buf) < n {
		chunk := make([]byte, 8192)
		nr, err := b.conn.Read(chunk)
		if nr > 0 {
			b.buf = append(b.buf, chunk[:nr]...)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *turnBufferedConn) readExact(n int) ([]byte, error) {
	if err := b.fill(n); err != nil {
		return nil, err
	}
	out := b.buf[:n]
	b.buf = b.buf[n:]
	return out, nil
}

func (b *turnBufferedConn) readSTUN() (*turnMessage, error) {
	for {
		if err := b.fill(turnHeaderSize); err != nil {
			return nil, err
		}
		length := int(binary.BigEndian.Uint16(b.buf[2:4]))
		if length > turnMaxMessage {
			return nil, errors.New("turn: oversized STUN message")
		}
		if err := b.fill(turnHeaderSize + length); err != nil {
			return nil, err
		}
		raw, err := b.readExact(turnHeaderSize + length)
		if err != nil {
			return nil, err
		}
		return parseTurnMessage(raw)
	}
}

func (b *turnBufferedConn) LocalAddr() net.Addr                { return b.conn.LocalAddr() }
func (b *turnBufferedConn) RemoteAddr() net.Addr               { return b.conn.RemoteAddr() }
func (b *turnBufferedConn) SetDeadline(t time.Time) error      { return b.conn.SetDeadline(t) }
func (b *turnBufferedConn) SetReadDeadline(t time.Time) error  { return b.conn.SetReadDeadline(t) }
func (b *turnBufferedConn) SetWriteDeadline(t time.Time) error { return b.conn.SetWriteDeadline(t) }

// turnStreamConn is the TCP stream returned by DialContext. On a bound RFC 6062
// connection the relay forwards raw bytes; channel != 0 enables ChannelData
// framing for the RFC 5766 fallback.
type turnStreamConn struct {
	*turnBufferedConn
	ctrl    net.Conn
	channel uint16
	payload []byte
}

func (c *turnStreamConn) Read(p []byte) (int, error) {
	if c.channel == 0 {
		return c.bufRead(p)
	}
	for {
		if len(c.payload) > 0 {
			n := copy(p, c.payload)
			c.payload = c.payload[n:]
			return n, nil
		}
		header, err := c.readExact(4)
		if err != nil {
			return 0, err
		}
		msgType := binary.BigEndian.Uint16(header[0:2])
		if msgType != turnChannelBase|c.channel {
			return 0, fmt.Errorf("turn: unexpected ChannelData type 0x%04x", msgType)
		}
		length := int(binary.BigEndian.Uint16(header[2:4]))
		if length > turnMaxMessage {
			return 0, errors.New("turn: oversized ChannelData message")
		}
		raw, err := c.readExact((length + 3) &^ 3)
		if err != nil {
			return 0, err
		}
		c.payload = raw[:length]
	}
}

func (c *turnStreamConn) bufRead(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.conn.Read(p)
}

func (c *turnStreamConn) Write(p []byte) (int, error) {
	if c.channel == 0 {
		return c.conn.Write(p)
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > turnMaxMessage {
			n = turnMaxMessage
		}
		frame := make([]byte, 4+((n+3)&^3))
		binary.BigEndian.PutUint16(frame[0:2], turnChannelBase|c.channel)
		binary.BigEndian.PutUint16(frame[2:4], uint16(n))
		copy(frame[4:], p[:n])
		if _, err := c.conn.Write(frame); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *turnStreamConn) Close() error {
	if c.ctrl != nil {
		_ = c.ctrl.Close()
	}
	return c.conn.Close()
}

type turnPacket struct {
	addr netip.AddrPort
	data []byte
}

// turnSession owns the read loop for a UDP allocation, dispatching Data
// indications to ReadFrom and transaction responses to pending requests.
type turnSession struct {
	*turnBufferedConn
	auth        *turnAuth
	writeMu     sync.Mutex
	permMu      sync.Mutex
	permissions map[netip.Addr]struct{}
	respMu      sync.Mutex
	responses   map[[12]byte]chan *turnMessage
	incoming    chan turnPacket
	done        chan struct{}
	closeOnce   sync.Once
}

func newTurnSession(c *turnBufferedConn, auth *turnAuth) *turnSession {
	s := &turnSession{
		turnBufferedConn: c,
		auth:             auth,
		permissions:      make(map[netip.Addr]struct{}),
		responses:        make(map[[12]byte]chan *turnMessage),
		incoming:         make(chan turnPacket, 64),
		done:             make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *turnSession) readLoop() {
	for {
		msg, err := s.readSTUN()
		if err != nil {
			_ = s.Close()
			return
		}
		s.respMu.Lock()
		ch := s.responses[msg.ID]
		s.respMu.Unlock()
		if ch != nil {
			select {
			case ch <- msg:
			case <-s.done:
			}
			continue
		}
		if msg.Type != turnMsgDataIndication {
			continue
		}
		peer, port, err := parseXORTurnAddress(msg.Attrs[turnAttrXORPeerAddress], msg.ID)
		if err != nil || len(msg.Attrs[turnAttrData]) == 0 {
			continue
		}
		packet := turnPacket{
			addr: netip.AddrPortFrom(peer, port),
			data: append([]byte(nil), msg.Attrs[turnAttrData]...),
		}
		select {
		case s.incoming <- packet:
		case <-s.done:
		}
	}
}

func (s *turnSession) request(msgType uint16, extras func(id [12]byte) [][]byte, want uint16) (*turnMessage, error) {
	msg, id := s.auth.sign(msgType, extras)
	ch := make(chan *turnMessage, 1)
	s.respMu.Lock()
	s.responses[id] = ch
	s.respMu.Unlock()
	defer func() {
		s.respMu.Lock()
		delete(s.responses, id)
		s.respMu.Unlock()
	}()

	s.writeMu.Lock()
	_, err := s.conn.Write(msg)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}

	timer := time.NewTimer(turnRequestTimeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp.Type != want {
			return nil, fmt.Errorf("turn: unexpected response 0x%04x (want 0x%04x): %s", resp.Type, want, turnErrorText(resp))
		}
		return resp, nil
	case <-timer.C:
		return nil, errors.New("turn: request timeout")
	case <-s.done:
		return nil, errors.New("turn: session closed")
	}
}

func (s *turnSession) ensurePermission(ip netip.Addr) error {
	s.permMu.Lock()
	defer s.permMu.Unlock()
	if _, ok := s.permissions[ip]; ok {
		return nil
	}
	_, err := s.request(turnMsgCreatePermissionRequest, turnPeerAttrs(ip, 0), turnMsgCreatePermissionSuccess)
	if err != nil {
		return err
	}
	s.permissions[ip] = struct{}{}
	return nil
}

func (s *turnSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.conn.Close()
	})
	return err
}

type turnPacketConn struct {
	*turnSession
}

func (pc *turnPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	addrPort, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		udpAddr, resolveErr := net.ResolveUDPAddr("udp", addr.String())
		if resolveErr != nil {
			return 0, resolveErr
		}
		ip, ok := netip.AddrFromSlice(udpAddr.IP)
		if !ok {
			return 0, errors.New("turn: invalid peer address")
		}
		addrPort = netip.AddrPortFrom(ip.Unmap(), uint16(udpAddr.Port))
	}
	if err = pc.ensurePermission(addrPort.Addr()); err != nil {
		return 0, err
	}

	indication, _ := pc.auth.sign(turnMsgSendIndication, func(id [12]byte) [][]byte {
		return [][]byte{
			turnTLV(turnAttrXORPeerAddress, xorTurnAddress(addrPort.Addr(), addrPort.Port(), id)),
			turnTLV(turnAttrData, b),
		}
	})
	pc.writeMu.Lock()
	_, err = pc.conn.Write(indication)
	pc.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (pc *turnPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case packet, ok := <-pc.incoming:
		if !ok {
			return 0, nil, io.EOF
		}
		return copy(b, packet.data), net.UDPAddrFromAddrPort(packet.addr), nil
	case <-pc.done:
		return 0, nil, io.EOF
	}
}
