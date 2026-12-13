package crypto

import (
	"container/list"
	"sync"
)

// DefaultHeaderCacheCapacity is the default bounded LRU size for HeaderCache.
const DefaultHeaderCacheCapacity = 2048

// CachedStreamHeader holds a parsed 0X40V2 fixed header along with any raw
// extended TLV header bytes. Plaintext DEKs are never cached.
type CachedStreamHeader struct {
	Header StreamHeader
	RawExt []byte
}

type headerCacheEntry struct {
	key string
	val CachedStreamHeader
}

// HeaderCache is a thread-safe bounded LRU cache mapping objectKey -> CachedStreamHeader
// to eliminate repeated 128-byte header GetRange round-trips during HTTP 206 streaming.
type HeaderCache struct {
	mu       sync.Mutex
	capacity int
	ll       *list.List
	items    map[string]*list.Element
}

// NewHeaderCache constructs a bounded LRU HeaderCache. If capacity <= 0,
// DefaultHeaderCacheCapacity (2048) is used.
func NewHeaderCache(capacity int) *HeaderCache {
	if capacity <= 0 {
		capacity = DefaultHeaderCacheCapacity
	}
	return &HeaderCache{
		capacity: capacity,
		ll:       list.New(),
		items:    make(map[string]*list.Element, capacity),
	}
}

// Get retrieves the cached header for key and marks it as most-recently used.
// Returns a defensive copy of RawExt so callers cannot mutate cached bytes.
func (c *HeaderCache) Get(key string) (CachedStreamHeader, bool) {
	if c == nil || key == "" {
		return CachedStreamHeader{}, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return CachedStreamHeader{}, false
	}
	c.ll.MoveToFront(elem)
	entry := elem.Value.(*headerCacheEntry)

	out := CachedStreamHeader{
		Header: entry.val.Header,
	}
	if len(entry.val.RawExt) > 0 {
		out.RawExt = make([]byte, len(entry.val.RawExt))
		copy(out.RawExt, entry.val.RawExt)
	}
	return out, true
}

// Put inserts or updates key in the LRU cache, evicting the least-recently used
// entry when the cache exceeds capacity. Stores a defensive copy of ext.
func (c *HeaderCache) Put(key string, hdr StreamHeader, ext []byte) {
	if c == nil || key == "" {
		return
	}

	var extCopy []byte
	if len(ext) > 0 {
		extCopy = make([]byte, len(ext))
		copy(extCopy, ext)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*headerCacheEntry)
		entry.val = CachedStreamHeader{
			Header: hdr,
			RawExt: extCopy,
		}
		c.ll.MoveToFront(elem)
		return
	}

	entry := &headerCacheEntry{
		key: key,
		val: CachedStreamHeader{
			Header: hdr,
			RawExt: extCopy,
		},
	}
	elem := c.ll.PushFront(entry)
	c.items[key] = elem

	if c.ll.Len() > c.capacity {
		oldest := c.ll.Back()
		if oldest != nil {
			c.ll.Remove(oldest)
			oldEntry := oldest.Value.(*headerCacheEntry)
			delete(c.items, oldEntry.key)
		}
	}
}

// Delete removes key from the cache if present.
func (c *HeaderCache) Delete(key string) {
	if c == nil || key == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		c.ll.Remove(elem)
		delete(c.items, key)
	}
}

// Len returns the current number of cached entries.
func (c *HeaderCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// Clear empties all cached entries.
func (c *HeaderCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	clear(c.items)
}
