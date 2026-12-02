package selfdns

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

const (
	totalPerSecond = 100

	sourcePerSecond = 10

	sourceSlots = 1024
)

type limiter struct {
	mu      sync.Mutex
	total   int64
	sources [sourceSlots]int64
	seed    maphash.Seed
}

func newLimiter() *limiter { return &limiter{seed: maphash.MakeSeed()} }

var budgets = newLimiter()

func (l *limiter) admit(from netip.Addr, now int64) budget {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !allow(&l.total, now, totalPerSecond) {
		return none
	}
	if !allow(&l.sources[l.slot(from)], now, sourcePerSecond) {
		return truncate
	}
	return full
}

func (l *limiter) slot(from netip.Addr) int {
	var key [9]byte
	from = from.Unmap()
	if from.Is4() {
		key[0] = 4
		a := from.As4()
		copy(key[1:], a[:3])
	} else {
		key[0] = 6
		a := from.As16()
		copy(key[1:], a[:7])
	}
	return int(maphash.Bytes(l.seed, key[:]) % sourceSlots)
}

func allow(tat *int64, now int64, perSecond int64) bool {
	interval := int64(time.Second) / perSecond
	t := max(*tat, now)
	if t-now > (perSecond-1)*interval {
		return false
	}
	*tat = t + interval
	return true
}

var epoch = time.Now()

func monotonic() int64 { return int64(time.Since(epoch)) }
