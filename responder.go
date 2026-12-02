package selfdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	tcpConns = 32

	tcpTime = 5 * time.Second

	reportEvery = time.Minute
)

var (
	tcpDeadline = tcpTime
	reportTick  = reportEvery
	logger      = func() *zap.Logger { return caddy.Log().Named("dns.providers.selfdns") }
)

var responders = caddy.NewUsagePool()

type registration struct {
	owner *Provider
	zone  string
	ns    string
}

type proof struct {
	owner *Provider
	name  string
	value string
}

type responder struct {
	addr netip.AddrPort
	udp  *net.UDPConn
	tcp  *net.TCPListener

	mu      sync.Mutex
	regs    []registration
	proofs  []proof
	conns   map[net.Conn]struct{}
	closing bool

	table atomic.Pointer[table]
	slots chan struct{}
	limit *limiter
	done  chan struct{}
	wg    sync.WaitGroup

	refused, dropped, truncated atomic.Uint64
	log                         func() *zap.Logger
}

func listen(addr netip.AddrPort) (*responder, error) {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		udp.Close()
		return nil, err
	}
	r := &responder{
		addr:  addr,
		udp:   udp,
		tcp:   tcp,
		conns: map[net.Conn]struct{}{},
		slots: make(chan struct{}, tcpConns),
		limit: budgets,
		done:  make(chan struct{}),
		log:   logger,
	}
	r.table.Store(&table{})
	r.wg.Add(3)
	go r.serveUDP()
	go r.serveTCP()
	go r.report()
	return r, nil
}

func (r *responder) Destruct() error {
	r.mu.Lock()
	r.closing = true
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
	close(r.done)
	r.udp.Close()
	r.tcp.Close()
	r.wg.Wait()
	return nil
}

func (r *responder) register(p *Provider, zone, ns string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, g := range r.regs {
		if g.zone != zone && (dns.IsSubDomain(g.zone, zone) || dns.IsSubDomain(zone, g.zone)) {
			return fmt.Errorf("selfdns: the zone %s and the zone %s, which %s already serves, hold one another: zones on one listen address may not", zone, g.zone, r.addr)
		}
	}
	r.regs = append(r.regs, registration{p, zone, ns})
	r.rebuild()
	return nil
}

func (r *responder) unregister(p *Provider) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regs = slices.DeleteFunc(r.regs, func(g registration) bool { return g.owner == p })
	var names []string
	r.proofs = slices.DeleteFunc(r.proofs, func(f proof) bool {
		if f.owner == p {
			names = append(names, f.name)
			return true
		}
		return false
	})
	r.rebuild()
	return names
}

func (r *responder) present(p *Provider, add []proof) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.ContainsFunc(r.regs, func(g registration) bool { return g.owner == p }) {
		return errors.New("selfdns: this provider's configuration was unloaded")
	}
	next := slices.Clone(r.proofs)
	for _, f := range add {
		if !slices.Contains(next, f) {
			next = append(next, f)
		}
	}
	values := map[string][]string{}
	for _, f := range next {
		if !slices.Contains(values[f.name], f.value) {
			values[f.name] = append(values[f.name], f.value)
		}
	}
	if len(values) > maxNames {
		return fmt.Errorf("selfdns: %d names already hold a proof, the most at once", maxNames)
	}
	for _, f := range add {
		if len(values[f.name]) > maxValues {
			return fmt.Errorf("selfdns: %s already holds %d proofs, the most at once", f.name, maxValues)
		}
	}
	r.proofs = next
	r.rebuild()
	return nil
}

func (r *responder) remove(p *Provider, name, value string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(r.proofs, proof{p, name, value})
	if i < 0 {
		return false
	}
	r.proofs = slices.Delete(r.proofs, i, i+1)
	r.rebuild()
	return true
}

func (r *responder) rebuild() {
	t := &table{zones: map[string]string{}, txt: map[string][]string{}}
	for _, g := range r.regs {
		t.zones[g.zone] = g.ns
	}
	for _, f := range r.proofs {
		if !slices.Contains(t.txt[f.name], f.value) {
			t.txt[f.name] = append(t.txt[f.name], f.value)
		}
	}
	r.table.Store(t)
}

func (r *responder) serveUDP() {
	defer r.wg.Done()
	buf := make([]byte, maxMessage+1)
	for {
		n, from, err := r.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if r.stopped(err) {
				return
			}
			continue
		}
		out, o := r.table.Load().handle(buf[:n], true, func() budget {
			return r.limit.admit(from.Addr(), monotonic())
		})
		r.count(o)
		if out != nil {
			r.udp.WriteToUDPAddrPort(out, from)
		}
	}
}

func (r *responder) serveTCP() {
	defer r.wg.Done()
	for {
		c, err := r.tcp.Accept()
		if err != nil {
			if r.stopped(err) {
				return
			}
			continue
		}
		select {
		case r.slots <- struct{}{}:
		default:
			c.Close()
			r.dropped.Add(1)
			continue
		}
		r.mu.Lock()
		if r.closing {
			r.mu.Unlock()
			c.Close()
			<-r.slots
			continue
		}
		r.conns[c] = struct{}{}
		r.mu.Unlock()
		r.wg.Add(1)
		go r.serveConn(c)
	}
}

func (r *responder) serveConn(c net.Conn) {
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
		c.Close()
		<-r.slots
		r.wg.Done()
	}()
	c.SetDeadline(time.Now().Add(tcpDeadline))
	buf := make([]byte, 2+maxMessage)
	for {
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(buf[:2]))
		if n > maxMessage {
			r.dropped.Add(1)
			return
		}
		if _, err := io.ReadFull(c, buf[2:2+n]); err != nil {
			return
		}
		out, o := r.table.Load().handle(buf[2:2+n], false, func() budget { return full })
		r.count(o)
		if out == nil {
			return
		}
		frame := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(frame, uint16(len(out)))
		copy(frame[2:], out)
		if _, err := c.Write(frame); err != nil {
			return
		}
	}
}

func (r *responder) stopped(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	select {
	case <-r.done:
		return true
	case <-time.After(10 * time.Millisecond):
		return false
	}
}

func (r *responder) count(o outcome) {
	switch o {
	case refused:
		r.refused.Add(1)
	case dropped:
		r.dropped.Add(1)
	case truncated:
		r.truncated.Add(1)
	}
}

func (r *responder) report() {
	defer r.wg.Done()
	t := time.NewTicker(reportTick)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-t.C:
			ref, drop, trunc := r.refused.Swap(0), r.dropped.Swap(0), r.truncated.Swap(0)
			if ref+drop+trunc > 0 {
				r.log().Info("questions not answered in full",
					zap.String("listen", r.addr.String()),
					zap.Uint64("refused", ref),
					zap.Uint64("dropped", drop),
					zap.Uint64("truncated", trunc))
			}
		}
	}
}
