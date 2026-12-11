package anytls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/buf"
	"github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/protocol"
	"github.com/v2fly/v2ray-core/v5/common/session"
	"github.com/v2fly/v2ray-core/v5/common/signal"
	"github.com/v2fly/v2ray-core/v5/features/policy"
	"github.com/v2fly/v2ray-core/v5/transport"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

const (
	maxIdleSessions = 64
	udpOverTCPHost  = "sp.v2.udp-over-tcp.arpa"
)

var socksAddress = protocol.NewAddressParser(
	protocol.AddressFamilyByte(1, net.AddressFamilyIPv4),
	protocol.AddressFamilyByte(3, net.AddressFamilyDomain),
	protocol.AddressFamilyByte(4, net.AddressFamilyIPv6),
)

type Client struct {
	server   net.Destination
	password [sha256.Size]byte
	policy   policy.Session
	padding  atomic.Pointer[paddingScheme]

	mu            sync.Mutex
	sessions      map[*wireSession]struct{}
	idle          []*wireSession
	sequence      uint64
	done          chan struct{}
	checkInterval time.Duration
	idleTimeout   time.Duration
	minIdle       int
}

func Validate(config *ClientConfig) error {
	address := config.GetAddress()
	if len(address.GetIp()) != net.IPv4len && len(address.GetIp()) != net.IPv6len && address.GetDomain() == "" {
		return errors.New("AnyTLS server address is required")
	}
	if config.GetPort() == 0 || config.GetPort() > 65535 {
		return errors.New("invalid AnyTLS server port")
	}
	if config.GetPassword() == "" {
		return errors.New("AnyTLS password is required")
	}
	if config.GetMinIdleSession() > maxIdleSessions {
		return fmt.Errorf("AnyTLS minIdleSession cannot exceed %d", maxIdleSessions)
	}
	return nil
}

func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if err := Validate(config); err != nil {
		return nil, err
	}
	p, err := parsePadding(defaultPadding)
	if err != nil {
		return nil, err
	}
	client := &Client{
		server:        net.TCPDestination(config.Address.AsAddress(), net.Port(config.Port)),
		password:      sha256.Sum256([]byte(config.Password)),
		policy:        core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager).ForLevel(config.Level),
		sessions:      make(map[*wireSession]struct{}),
		done:          make(chan struct{}),
		checkInterval: time.Duration(config.IdleSessionCheckInterval) * time.Second,
		idleTimeout:   time.Duration(config.IdleSessionTimeout) * time.Second,
		minIdle:       int(config.MinIdleSession),
	}
	if client.checkInterval == 0 {
		client.checkInterval = 30 * time.Second
	}
	if client.idleTimeout == 0 {
		client.idleTimeout = 60 * time.Second
	}
	client.padding.Store(p)
	go client.reapIdle()
	return client, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	if c.sessions == nil {
		c.mu.Unlock()
		return nil
	}
	close(c.done)
	sessions := c.sessions
	c.sessions = nil
	c.idle = nil
	c.mu.Unlock()
	for s := range sessions {
		s.close()
	}
	return nil
}

func (c *Client) reapIdle() {
	ticker := time.NewTicker(c.checkInterval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			c.expireIdle(now)
		case <-c.done:
			return
		}
	}
}

func (c *Client) expireIdle(now time.Time) {
	c.mu.Lock()
	remaining := c.idle[:0]
	var expired []*wireSession
	for i, s := range c.idle {
		if i < len(c.idle)-c.minIdle && now.Sub(s.idleSince) >= c.idleTimeout {
			delete(c.sessions, s)
			expired = append(expired, s)
		} else {
			remaining = append(remaining, s)
		}
	}
	clear(c.idle[len(remaining):])
	c.idle = remaining
	c.mu.Unlock()
	for _, s := range expired {
		s.close()
	}
}

func (c *Client) takeIdle() *wireSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	last := len(c.idle) - 1
	if last < 0 {
		return nil
	}
	s := c.idle[last]
	c.idle[last] = nil
	c.idle = c.idle[:last]
	return s
}

func (c *Client) recycle(s *wireSession) {
	c.mu.Lock()
	if c.sessions != nil && len(c.idle) < maxIdleSessions {
		s.idleSince = time.Now()
		i := sort.Search(len(c.idle), func(i int) bool { return c.idle[i].sequence > s.sequence })
		c.idle = append(c.idle, nil)
		copy(c.idle[i+1:], c.idle[i:])
		c.idle[i] = s
		c.mu.Unlock()
		return
	}
	delete(c.sessions, s)
	c.mu.Unlock()
	s.close()
}

func (c *Client) discard(s *wireSession) {
	c.mu.Lock()
	delete(c.sessions, s)
	c.mu.Unlock()
	s.close()
}

func (c *Client) dial(ctx context.Context, dialer internet.Dialer) (*wireSession, error) {
	conn, err := dialer.Dial(ctx, c.server)
	if err != nil {
		return nil, err
	}
	wrapped := conn
	if statsConn, ok := conn.(*internet.StatCouterConnection); ok {
		wrapped = statsConn.Connection
	}
	secured, ok := wrapped.(interface{ HandshakeContext(context.Context) error })
	if !ok {
		_ = conn.Close()
		return nil, errors.New("AnyTLS requires a TLS or uTLS secured TCP connection")
	}
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}

	s := &wireSession{conn: conn, padding: c.padding.Load(), updatePadding: c.padding.Store, packet: 1}
	c.mu.Lock()
	if c.sessions == nil {
		c.mu.Unlock()
		s.close()
		return nil, io.ErrClosedPipe
	}
	c.sequence++
	s.sequence = c.sequence
	c.sessions[s] = struct{}{}
	c.mu.Unlock()
	return s, nil
}

func (c *Client) open(ctx context.Context, s *wireSession, header []byte, fresh bool) (*stream, error) {
	deadline, _ := ctx.Deadline()
	if err := s.conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, s.close)
	defer stop()
	if fresh {
		padding := 0
		if rule := s.padding.rules[0]; len(rule) > 0 {
			padding = rule[0].size()
		}
		auth := make([]byte, sha256.Size+2+padding)
		copy(auth, c.password[:])
		binary.BigEndian.PutUint16(auth[sha256.Size:], uint16(padding))
		if err := s.writeRecord(auth); err != nil {
			return nil, err
		}
	}
	st, err := s.open(header, "v2fly/"+core.Version())
	if err == nil && !fresh && s.peerVersion2 {
		err = st.confirm()
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return st, nil
}

func (c *Client) acquire(ctx context.Context, dialer internet.Dialer, header []byte) (*stream, error) {
	if s := c.takeIdle(); s != nil {
		reuseCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		st, err := c.open(reuseCtx, s, header, false)
		cancel()
		if err == nil {
			return st, nil
		}
		c.discard(s)
		var rejected serverRejection
		if errors.As(err, &rejected) {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, err := c.dial(ctx, dialer)
	if err != nil {
		return nil, err
	}
	st, err := c.open(ctx, s, header, true)
	if err != nil {
		c.discard(s)
	}
	return st, err
}

func requestHeader(dest net.Destination) ([]byte, error) {
	var header bytes.Buffer
	if dest.Network == net.Network_UDP {
		if err := socksAddress.WriteAddressPort(&header, net.DomainAddress(udpOverTCPHost), 0); err != nil {
			return nil, err
		}
		header.WriteByte(1)
	}
	if err := socksAddress.WriteAddressPort(&header, dest.Address, dest.Port); err != nil {
		return nil, err
	}
	return header.Bytes(), nil
}

func (c *Client) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	out := session.OutboundFromContext(ctx)
	if out == nil || out.Target.Address == nil || out.Target.Port == 0 ||
		(out.Target.Network != net.Network_TCP && out.Target.Network != net.Network_UDP) {
		return errors.New("AnyTLS target must be a TCP or UDP destination")
	}
	header, err := requestHeader(out.Target)
	if err != nil {
		return err
	}
	st, err := c.acquire(ctx, dialer, header)
	if err != nil {
		return fmt.Errorf("open AnyTLS stream: %w", err)
	}
	s := st.session
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	activity := signal.CancelAfterInactivity(ctx, cancel, c.policy.Timeouts.ConnectionIdle)
	defer activity.SetTimeout(0)
	defer common.Interrupt(link.Reader)
	stop := context.AfterFunc(ctx, s.close)
	reusable := false
	defer func() {
		if stop() && reusable {
			c.recycle(s)
		} else {
			c.discard(s)
		}
	}()

	var uplink buf.Writer = buf.NewWriter(st)
	var downlink buf.Reader = buf.NewReader(st)
	if out.Target.Network == net.Network_UDP {
		uplink = datagramWriter{st}
		downlink = datagramReader{st}
	}
	upload := make(chan error, 1)
	download := make(chan error, 1)
	go func() {
		upload <- buf.Copy(link.Reader, uplink, buf.UpdateActivity(activity))
	}()
	go func() {
		download <- buf.Copy(downlink, link.Writer, buf.UpdateActivity(activity))
	}()

	for {
		select {
		case err := <-download:
			if err != nil {
				return err
			}
			// A peer FIN stops new writes. Synchronize with a write already in progress
			// before returning the exclusive session to the pool.
			s.writeMu.Lock()
			reusable = st.finished.Load() && s.writeErr == nil
			s.writeMu.Unlock()
			return nil
		case err := <-upload:
			if err != nil && !st.finished.Load() {
				return err
			}
			upload = nil
			activity.SetTimeout(c.policy.Timeouts.DownlinkOnly)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func init() {
	common.Must(common.RegisterConfig((*ClientConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewClient(ctx, config.(*ClientConfig))
	}))
}
