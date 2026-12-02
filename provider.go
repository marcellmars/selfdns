package selfdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func init() { caddy.RegisterModule(new(Provider)) }

type Provider struct {
	Listen string `json:"listen,omitempty"`

	Zone string `json:"zone,omitempty"`

	NS string `json:"ns,omitempty"`

	key    string
	zone   string
	r      atomic.Pointer[responder]
	logger *zap.Logger
}

func (*Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "dns.providers.selfdns", New: func() caddy.Module { return new(Provider) }}
}

func (p *Provider) Provision(ctx caddy.Context) error {
	p.logger = ctx.Logger()
	addr, err := listenAddr(p.Listen)
	if err != nil {
		return err
	}
	zone, err := canonical(p.Zone)
	if err != nil {
		return fmt.Errorf("selfdns: zone %q: %v", p.Zone, err)
	}
	if strings.Count(zone, ".") < 2 {
		return fmt.Errorf("selfdns: zone %q: two labels at least, such as certs.example.net", p.Zone)
	}
	if _, err := canonical("hostmaster." + zone); err != nil {
		return fmt.Errorf("selfdns: zone %q: too long for its SOA", p.Zone)
	}
	ns, err := canonical(p.NS)
	if err != nil {
		return fmt.Errorf("selfdns: ns %q: %v", p.NS, err)
	}
	key := addr.String()
	v, _, err := responders.LoadOrNew(key, func() (caddy.Destructor, error) { return listen(addr) })
	if err != nil {
		return fmt.Errorf("selfdns: listen %s: %w", key, err)
	}
	r := v.(*responder)
	if err := r.register(p, zone, ns); err != nil {
		responders.Delete(key)
		return err
	}
	p.key, p.zone = key, zone
	p.r.Store(r)
	return nil
}

func (p *Provider) Cleanup() error {
	r := p.r.Swap(nil)
	if r == nil {
		return nil
	}
	for _, name := range r.unregister(p) {
		p.logger.Info("proof removed with its configuration", zap.String("name", name))
	}
	_, err := responders.Delete(p.key)
	return err
}

func (p *Provider) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	r := p.r.Load()
	if r == nil {
		return nil, errors.New("selfdns: this provider's configuration was unloaded")
	}
	if z, err := canonical(zone); err != nil || z != p.zone {
		return nil, fmt.Errorf("selfdns: Caddy found the zone %q, not %q: the zone needs an NS record in its parent naming this machine, and the tls block a dns_challenge_override_domain inside it", zone, p.Zone)
	}
	add := make([]proof, 0, len(recs))
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" {
			return nil, fmt.Errorf("selfdns: only TXT records, not %s", rr.Type)
		}
		names, err := p.names(rr.Name)
		if err != nil {
			return nil, err
		}
		if !isProof(rr.Data) {
			return nil, fmt.Errorf("selfdns: a TXT value for %s is not an ACME proof (%d characters of base64url)", names[0], proofLen)
		}
		for _, name := range names {
			add = append(add, proof{p, name, rr.Data})
		}
	}
	if err := r.present(p, add); err != nil {
		return nil, err
	}
	for _, f := range add {
		p.logger.Info("proof presented", zap.String("name", f.name))
	}
	return recs, nil
}

func (p *Provider) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	r := p.r.Load()
	if r == nil {
		return nil, nil
	}
	var deleted []libdns.Record
	for _, rec := range recs {
		rr := rec.RR()
		if rr.Type != "TXT" {
			continue
		}
		names, err := p.names(rr.Name)
		if err != nil {
			continue
		}
		held := false
		for _, name := range names {
			if r.remove(p, name, rr.Data) {
				held = true
				p.logger.Info("proof cleaned up", zap.String("name", name))
			}
		}
		if held {
			deleted = append(deleted, rec)
		}
	}
	return deleted, nil
}

func (p *Provider) names(name string) ([]string, error) {
	var out []string
	switch {
	case name == "" || name == "@":
		out = []string{p.zone}
	case dns.IsFqdn(name):
		n, err := canonical(name)
		if err != nil {
			return nil, fmt.Errorf("selfdns: name %q: %v", name, err)
		}
		out = []string{n}
	default:
		if n, err := canonical(name + "." + p.zone); err == nil {
			out = append(out, n)
		}
		if n, err := canonical(name); err == nil && dns.IsSubDomain(p.zone, n) {
			out = append(out, n)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("selfdns: name %q is no name inside the zone %s", name, p.zone)
		}
	}
	for _, n := range out {
		if !dns.IsSubDomain(p.zone, n) {
			return nil, fmt.Errorf("selfdns: %s is not inside the zone %s", n, p.zone)
		}
	}
	return out, nil
}

func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		var dst *string
		switch d.Val() {
		case "listen":
			dst = &p.Listen
		case "zone":
			dst = &p.Zone
		case "ns":
			dst = &p.NS
		default:
			return d.Errf("selfdns: unknown subdirective %q", d.Val())
		}
		if *dst != "" {
			return d.Errf("selfdns: %s given twice", d.Val())
		}
		if !d.NextArg() {
			return d.ArgErr()
		}
		*dst = d.Val()
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	return nil
}

func listenAddr(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return netip.AddrPort{}, fmt.Errorf("selfdns: listen %q: an IP address of this machine, with :PORT or without it (53)", s)
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if ap.Addr().IsUnspecified() {
		return netip.AddrPort{}, fmt.Errorf("selfdns: listen %q: a named address, not every address", s)
	}

	if ap.Addr().IsMulticast() || ap.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.AddrPort{}, fmt.Errorf("selfdns: listen %q: an address of this machine, not a multicast or broadcast one", s)
	}
	if p, ok := directedBroadcast(ap.Addr(), interfacePrefixes()); ok {
		return netip.AddrPort{}, fmt.Errorf("selfdns: listen %q: the broadcast address of %s, not an address of this machine", s, p)
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("selfdns: listen %q: port 0", s)
	}
	return ap, nil
}

func interfacePrefixes() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		if ok {
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
		}
	}
	return out
}

func directedBroadcast(a netip.Addr, prefixes []netip.Prefix) (netip.Prefix, bool) {
	if !a.Is4() {
		return netip.Prefix{}, false
	}
	for _, p := range prefixes {
		if !p.Addr().Is4() || p.Bits() >= 31 {
			continue
		}
		net4 := p.Masked().Addr().As4()
		b := binary.BigEndian.Uint32(net4[:]) | (1<<(32-p.Bits()) - 1)
		if a == netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, b))) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func canonical(s string) (string, error) {
	if s == "" || s == "." {
		return "", errors.New("a domain name is required")
	}
	if _, ok := dns.IsDomainName(s); !ok {
		return "", errors.New("not a domain name")
	}
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(dns.Fqdn(s), buf, 0, nil, false)
	if err != nil {
		return "", err
	}
	name, _, err := dns.UnpackDomainName(buf[:n], 0)
	if err != nil {
		return "", err
	}
	return strings.ToLower(name), nil
}

func isProof(v string) bool {
	if len(v) != proofLen {
		return false
	}
	for _, c := range []byte(v) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

var (
	_ caddy.Provisioner     = (*Provider)(nil)
	_ caddy.CleanerUpper    = (*Provider)(nil)
	_ caddyfile.Unmarshaler = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
