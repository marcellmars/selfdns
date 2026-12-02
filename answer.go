package selfdns

import (
	"encoding/binary"
	"strings"

	"github.com/miekg/dns"
)

const (
	maxMessage = 512

	maxNames = 64

	maxValues = 4

	proofLen = 43

	proofTTL = 1
	zoneTTL  = 60

	negativeTTL = 1
)

type budget int

const (
	full budget = iota
	truncate
	none
)

type outcome int

const (
	answered outcome = iota
	refused
	truncated
	dropped
)

type table struct {
	zones map[string]string
	txt   map[string][]string
}

func (t *table) handle(in []byte, udp bool, admit func() budget) ([]byte, outcome) {
	if len(in) > maxMessage || !complete(in, !udp) {
		return nil, dropped
	}
	q := new(dns.Msg)
	if err := q.Unpack(in); err != nil || q.Response {
		return nil, dropped
	}
	b := admit()
	if b == none {
		return nil, dropped
	}
	r := new(dns.Msg)
	r.SetReply(q)
	r.Compress = true
	if opt := q.IsEdns0(); opt != nil {
		o := new(dns.OPT)
		o.Hdr.Name = "."
		o.Hdr.Rrtype = dns.TypeOPT
		o.SetUDPSize(maxMessage)
		o.SetDo(opt.Do())
		r.Extra = append(r.Extra, o)
		if opt.Version() != 0 {
			r.Rcode = dns.RcodeBadVers
			return small(r, in, refused)
		}
	}
	if b == truncate {
		r.Truncated = true
		return small(r, in, truncated)
	}
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery {
		r.Rcode = dns.RcodeRefused
		return small(r, in, refused)
	}
	qu := q.Question[0]
	if qu.Qclass != dns.ClassINET || qu.Qtype == dns.TypeAXFR || qu.Qtype == dns.TypeIXFR {
		r.Rcode = dns.RcodeRefused
		return small(r, in, refused)
	}
	name := strings.ToLower(qu.Name)
	zone := t.zoneOf(name)
	if zone == "" {
		r.Rcode = dns.RcodeRefused
		return small(r, in, refused)
	}
	t.fill(r, qu, name, zone)
	out, err := r.Pack()
	if err != nil {
		return nil, dropped
	}
	if udp && len(out) > maxMessage {

		r.Answer, r.Ns = nil, nil
		r.Truncated = true
		return small(r, in, truncated)
	}
	return out, answered
}

func complete(msg []byte, tcp bool) bool {
	if len(msg) < 12 {
		return false
	}
	count := func(i int) int { return int(binary.BigEndian.Uint16(msg[i:])) }
	qd, an, ns, ar := count(4), count(6), count(8), count(10)
	off := 12
	if int(msg[2]>>3&0xf) == dns.OpcodeStateful {
		if !tcp || count(0) == 0 || qd+an+ns+ar != 0 || len(msg) == off {
			return false
		}
		for ; off < len(msg); off += 4 + count(off+2) {
			if off+4 > len(msg) {
				return false
			}
		}
		return off == len(msg)
	}
	for range qd {
		if off = skipName(msg, off); off < 0 || off+4 > len(msg) {
			return false
		}
		off += 4
	}
	if an != 0 || ns != 0 || ar > 1 {
		return false
	}
	if ar == 1 {

		if off+11 > len(msg) || msg[off] != 0 || count(off+1) != int(dns.TypeOPT) {
			return false
		}
		end := off + 11 + count(off+9)
		if end != len(msg) {
			return false
		}
		for off += 11; off < end; off += 4 + count(off+2) {
			if off+4 > end || off+4+count(off+2) > end {
				return false
			}

			if count(off) == dns.EDNS0SUBNET {
				if n := count(off + 2); n < 4 || n != 4+(int(msg[off+6])+7)/8 {
					return false
				}
			}
		}
		if off != end {
			return false
		}
	}
	return off == len(msg)
}

func skipName(msg []byte, off int) int {
	for off < len(msg) {
		c := int(msg[off])
		switch {
		case c == 0:
			return off + 1
		case c&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return -1
			}
			return off + 2
		case c&0xc0 != 0:
			return -1
		}
		off += 1 + c
	}
	return -1
}

func small(r *dns.Msg, in []byte, o outcome) ([]byte, outcome) {
	out, err := r.Pack()
	if err != nil || len(out) > len(in) {
		return nil, dropped
	}
	return out, o
}

func (t *table) zoneOf(name string) string {
	for _, i := range dns.Split(name) {
		if _, ok := t.zones[name[i:]]; ok {
			return name[i:]
		}
	}
	return ""
}

func (t *table) fill(r *dns.Msg, qu dns.Question, name, zone string) {
	r.Authoritative = true
	ns := t.zones[zone]
	switch {
	case name == zone && qu.Qtype == dns.TypeSOA:
		r.Answer = append(r.Answer, soa(qu.Name, zone, ns))
		return
	case name == zone && qu.Qtype == dns.TypeNS:
		r.Answer = append(r.Answer, &dns.NS{Hdr: header(qu.Name, dns.TypeNS, zoneTTL), Ns: ns})
		return
	case qu.Qtype == dns.TypeTXT && len(t.txt[name]) > 0:
		for _, v := range t.txt[name] {
			r.Answer = append(r.Answer, &dns.TXT{Hdr: header(qu.Name, dns.TypeTXT, proofTTL), Txt: []string{v}})
		}
		return
	}
	if !t.exists(name, zone) {
		r.Rcode = dns.RcodeNameError
	}

	neg := soa(zone, zone, ns)
	neg.Hdr.Ttl = negativeTTL
	r.Ns = append(r.Ns, neg)
}

func (t *table) exists(name, zone string) bool {
	if name == zone || len(t.txt[name]) > 0 {
		return true
	}
	for n := range t.txt {
		if dns.IsSubDomain(name, n) {
			return true
		}
	}
	return false
}

func header(name string, rrtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}
}

func soa(owner, zone, ns string) *dns.SOA {
	return &dns.SOA{
		Hdr:     header(owner, dns.TypeSOA, zoneTTL),
		Ns:      ns,
		Mbox:    "hostmaster." + zone,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  negativeTTL,
	}
}
