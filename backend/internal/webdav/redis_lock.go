package webdav

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	xwebdav "golang.org/x/net/webdav"
)

const (
	davRedisLockHoldTTL      = 5 * time.Minute
	davRedisLockOpTimeout    = 3 * time.Second
	davRedisLockKeyGraceMs   = 60_000
	davRedisGlobalLockKey    = "webdav:locks:global"
	davRedisUserLockKeyFmt   = "webdav:locks:u:%d"
)

// Entry encoding in the per-user Redis hash (field = lock token):
//   "<zeroDepth>|<expiryMs>|<heldToken>|<heldExpMs>|<durationNs>|<rootLen>|<root><ownerXML>"
// Fixed ASCII pipe-delimited numeric/UUID header followed by exact-length root and verbatim ownerXML,
// allowing arbitrary bytes (including '|', XML, Unicode) in root and ownerXML with zero JSON escaping.
const davRedisLockLuaHelpers = `
local function parse_entry(val)
	if type(val) ~= "string" then return nil end
	local p1 = string.find(val, "|", 1, true)
	if not p1 then return nil end
	local p2 = string.find(val, "|", p1 + 1, true)
	if not p2 then return nil end
	local p3 = string.find(val, "|", p2 + 1, true)
	if not p3 then return nil end
	local p4 = string.find(val, "|", p3 + 1, true)
	if not p4 then return nil end
	local p5 = string.find(val, "|", p4 + 1, true)
	if not p5 then return nil end
	local p6 = string.find(val, "|", p5 + 1, true)
	if not p6 then return nil end
	local zd = tonumber(string.sub(val, 1, p1 - 1))
	local expMs = tonumber(string.sub(val, p1 + 1, p2 - 1))
	local heldTok = string.sub(val, p2 + 1, p3 - 1)
	local heldExp = tonumber(string.sub(val, p3 + 1, p4 - 1))
	local durNs = string.sub(val, p4 + 1, p5 - 1)
	local rootLen = tonumber(string.sub(val, p5 + 1, p6 - 1))
	if not zd or not expMs or not heldExp or not rootLen then return nil end
	if rootLen < 0 or (p6 + rootLen) > #val then return nil end
	local rootStart = p6 + 1
	local rootEnd = p6 + rootLen
	local root = string.sub(val, rootStart, rootEnd)
	local owner = string.sub(val, rootEnd + 1)
	return zd, expMs, heldTok, heldExp, durNs, root, owner
end

local function encode_entry(zd, expMs, heldTok, heldExp, durNs, root, owner)
	return tostring(zd) .. "|" .. tostring(expMs) .. "|" .. heldTok .. "|" .. tostring(heldExp) .. "|" .. tostring(durNs) .. "|" .. tostring(#root) .. "|" .. root .. owner
end

local function is_held(heldTok, heldExp, nowMs)
	return heldTok ~= "" and heldExp > nowMs
end

local function is_ancestor(anc, desc)
	if anc == "/" then
		return desc ~= "/"
	end
	local prefix = anc .. "/"
	return string.sub(desc, 1, #prefix) == prefix
end

local function covers(root, zd, target)
	if target == root then
		return true
	end
	if zd == 1 then
		return false
	end
	return is_ancestor(root, target)
end

local function conflicts(rootA, zdA, rootB, zdB)
	if rootA == rootB then
		return true
	end
	if zdA == 0 and is_ancestor(rootA, rootB) then
		return true
	end
	if zdB == 0 and is_ancestor(rootB, rootA) then
		return true
	end
	return false
end

local function prune_and_load(key, nowMs)
	local raw = redis.call("HGETALL", key)
	local active = {}
	local count = 0
	local maxExp = 0
	for i = 1, #raw, 2 do
		local tok = raw[i]
		local val = raw[i + 1]
		local zd, expMs, heldTok, heldExp, durNs, root, owner = parse_entry(val)
		if not zd then
			redis.call("HDEL", key, tok)
		else
			local held = is_held(heldTok, heldExp, nowMs)
			if not held and expMs <= nowMs then
				redis.call("HDEL", key, tok)
			else
				active[tok] = {
					zd = zd,
					expMs = expMs,
					heldTok = heldTok,
					heldExp = heldExp,
					held = held,
					durNs = durNs,
					root = root,
					owner = owner,
				}
				count = count + 1
				if expMs > maxExp then maxExp = expMs end
				if held and heldExp > maxExp then maxExp = heldExp end
			end
		end
	end
	return active, count, maxExp
end

local function update_key_ttl(key, nowMs, maxExp, graceMs)
	local rem = (maxExp - nowMs) + graceMs
	if rem < graceMs then
		rem = graceMs
	end
	redis.call("PEXPIRE", key, rem)
end
`

var (
	davRedisCreateScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local token = ARGV[2]
local newRoot = ARGV[3]
local newZD = tonumber(ARGV[4])
local newExpMs = tonumber(ARGV[5])
local newDurNs = ARGV[6]
local newOwner = ARGV[7]
local maxLocks = tonumber(ARGV[8])
local graceMs = tonumber(ARGV[9])

local active, count, maxExp = prune_and_load(key, nowMs)
if count >= maxLocks then
	return "ERR_LOCKED"
end
for _, entry in pairs(active) do
	if conflicts(entry.root, entry.zd, newRoot, newZD) then
		return "ERR_LOCKED"
	end
end

redis.call("HSET", key, token, encode_entry(newZD, newExpMs, "", 0, newDurNs, newRoot, newOwner))
if newExpMs > maxExp then
	maxExp = newExpMs
end
update_key_ttl(key, nowMs, maxExp, graceMs)
return "OK"
`)

	davRedisConfirmScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local name0 = ARGV[2]
local name1 = ARGV[3]
local holdTok = ARGV[4]
local holdExpMs = tonumber(ARGV[5])
local graceMs = tonumber(ARGV[6])

local active, _, maxExp = prune_and_load(key, nowMs)

local function find_match(target)
	if target == "" then
		return ""
	end
	for i = 7, #ARGV do
		local tok = ARGV[i]
		local entry = active[tok]
		if entry and (not entry.held) and covers(entry.root, entry.zd, target) then
			return tok
		end
	end
	return nil
end

local t0 = ""
if name0 ~= "" then
	t0 = find_match(name0)
	if not t0 then
		return {"ERR_CONFIRM"}
	end
end

local t1 = ""
if name1 ~= "" then
	t1 = find_match(name1)
	if not t1 then
		return {"ERR_CONFIRM"}
	end
end

if t1 == t0 then
	t1 = ""
end

local function hold_token(tok)
	if tok == "" then return end
	local e = active[tok]
	redis.call("HSET", key, tok, encode_entry(e.zd, e.expMs, holdTok, holdExpMs, e.durNs, e.root, e.owner))
	if holdExpMs > maxExp then
		maxExp = holdExpMs
	end
end

hold_token(t0)
hold_token(t1)
if t0 ~= "" or t1 ~= "" then
	update_key_ttl(key, nowMs, maxExp, graceMs)
end
return {"OK", t0, t1}
`)

	davRedisReleaseHoldScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local holdTok = ARGV[1]
for i = 2, #ARGV do
	local tok = ARGV[i]
	if tok ~= "" then
		local val = redis.call("HGET", key, tok)
		if val then
			local zd, expMs, curHold, _, durNs, root, owner = parse_entry(val)
			if zd and curHold == holdTok then
				redis.call("HSET", key, tok, encode_entry(zd, expMs, "", 0, durNs, root, owner))
			end
		end
	end
end
return 1
`)

	davRedisRenewHoldScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local holdTok = ARGV[2]
local newHoldExpMs = tonumber(ARGV[3])
local graceMs = tonumber(ARGV[4])
local renewed = 0
local maxExp = newHoldExpMs
for i = 5, #ARGV do
	local tok = ARGV[i]
	if tok ~= "" then
		local val = redis.call("HGET", key, tok)
		if val then
			local zd, expMs, curHold, _, durNs, root, owner = parse_entry(val)
			if zd and curHold == holdTok then
				redis.call("HSET", key, tok, encode_entry(zd, expMs, holdTok, newHoldExpMs, durNs, root, owner))
				renewed = renewed + 1
				if expMs > maxExp then
					maxExp = expMs
				end
			end
		end
	end
end
if renewed > 0 then
	local curPTTL = redis.call("PTTL", key)
	local desiredRem = (maxExp - nowMs) + graceMs
	if desiredRem < graceMs then
		desiredRem = graceMs
	end
	if curPTTL < desiredRem then
		redis.call("PEXPIRE", key, desiredRem)
	end
end
return renewed
`)

	davRedisRefreshScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local token = ARGV[2]
local newExpMs = tonumber(ARGV[3])
local newDurNs = ARGV[4]
local graceMs = tonumber(ARGV[5])

local active, _, maxExp = prune_and_load(key, nowMs)
local entry = active[token]
if not entry then
	return {"ERR_NO_SUCH_LOCK"}
end
if entry.held then
	return {"ERR_LOCKED"}
end

redis.call("HSET", key, token, encode_entry(entry.zd, newExpMs, "", 0, newDurNs, entry.root, entry.owner))
if newExpMs > maxExp then
	maxExp = newExpMs
end
update_key_ttl(key, nowMs, maxExp, graceMs)
return {"OK", tostring(entry.zd), entry.root, entry.owner}
`)

	davRedisUnlockScript = redis.NewScript(davRedisLockLuaHelpers + `
local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local token = ARGV[2]

local active = prune_and_load(key, nowMs)
local entry = active[token]
if not entry then
	return "ERR_NO_SUCH_LOCK"
end
if entry.held then
	return "ERR_LOCKED"
end
redis.call("HDEL", key, token)
if redis.call("HLEN", key) == 0 then
	redis.call("DEL", key)
end
return "OK"
`)
)

// redisLockSystem implements golang.org/x/net/webdav.LockSystem backed by an atomic
// per-namespace Redis hash with TTLs, bounded lock count, OwnerXML size cap, and
// crash-safe fenced Confirm holds for multi-replica WebDAV deployments.
type redisLockSystem struct {
	client      *redis.Client
	key         string
	maxLocks    int
	maxOwnerLen int
	maxDuration time.Duration
	holdTTL     time.Duration
}

var _ xwebdav.LockSystem = (*redisLockSystem)(nil)

// NewRedisLockSystem returns a distributed Redis-backed WebDAV LockSystem suitable for
// multi-replica deployments. When client is nil, it falls back to boundedLockSystem.
func NewRedisLockSystem(client *redis.Client) xwebdav.LockSystem {
	if client == nil {
		return newBoundedLockSystem(davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration)
	}
	return newRedisLockSystem(client, davRedisGlobalLockKey, davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration, davRedisLockHoldTTL)
}

// NewRedisLockSystemForUser returns a per-user Redis-backed WebDAV LockSystem isolated
// under webdav:locks:u:<userID>. When client is nil, it falls back to boundedLockSystem.
func NewRedisLockSystemForUser(client *redis.Client, userID uint) xwebdav.LockSystem {
	if client == nil {
		return newBoundedLockSystem(davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration)
	}
	return newRedisLockSystem(client, fmt.Sprintf(davRedisUserLockKeyFmt, userID), davMaxLocksPerUser, davMaxLockOwnerBytes, davMaxLockDuration, davRedisLockHoldTTL)
}

func newRedisLockSystem(
	client *redis.Client,
	key string,
	maxLocks int,
	maxOwnerLen int,
	maxDuration time.Duration,
	holdTTL time.Duration,
) *redisLockSystem {
	if maxLocks <= 0 {
		maxLocks = davMaxLocksPerUser
	}
	if maxOwnerLen <= 0 {
		maxOwnerLen = davMaxLockOwnerBytes
	}
	if maxDuration <= 0 {
		maxDuration = davMaxLockDuration
	}
	if holdTTL <= 0 {
		holdTTL = davRedisLockHoldTTL
	}
	return &redisLockSystem{
		client:      client,
		key:         key,
		maxLocks:    maxLocks,
		maxOwnerLen: maxOwnerLen,
		maxDuration: maxDuration,
		holdTTL:     holdTTL,
	}
}

func (r *redisLockSystem) clampDuration(d time.Duration) time.Duration {
	if d <= 0 || d > r.maxDuration {
		return r.maxDuration
	}
	return d
}

func slashCleanDAV(name string) string {
	if name == "" {
		return ""
	}
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	return path.Clean(name)
}

func (r *redisLockSystem) Create(now time.Time, details xwebdav.LockDetails) (string, error) {
	if len(details.OwnerXML) > r.maxOwnerLen {
		return "", errLockOwnerTooLarge
	}
	duration := r.clampDuration(details.Duration)
	root := slashCleanDAV(details.Root)
	if root == "" {
		root = "/"
	}
	token := "urn:uuid:" + uuid.NewString()
	nowMs := now.UnixMilli()
	expMs := now.Add(duration).UnixMilli()
	zd := 0
	if details.ZeroDepth {
		zd = 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), davRedisLockOpTimeout)
	defer cancel()

	res, err := davRedisCreateScript.Run(
		ctx,
		r.client,
		[]string{r.key},
		nowMs,
		token,
		root,
		zd,
		expMs,
		strconv.FormatInt(duration.Nanoseconds(), 10),
		details.OwnerXML,
		r.maxLocks,
		davRedisLockKeyGraceMs,
	).Text()
	if err != nil {
		return "", fmt.Errorf("webdav: redis lock create failed: %w", err)
	}
	if res == "ERR_LOCKED" {
		return "", xwebdav.ErrLocked
	}
	if res != "OK" {
		return "", fmt.Errorf("webdav: unexpected redis lock create result: %s", res)
	}
	return token, nil
}

func (r *redisLockSystem) Confirm(now time.Time, name0, name1 string, conditions ...xwebdav.Condition) (func(), error) {
	c0 := slashCleanDAV(name0)
	c1 := slashCleanDAV(name1)
	if c0 == "" && c1 == "" {
		return func() {}, nil
	}

	holdToken := uuid.NewString()
	nowMs := now.UnixMilli()
	holdExpMs := now.Add(r.holdTTL).UnixMilli()

	args := make([]any, 0, 6+len(conditions))
	args = append(args, nowMs, c0, c1, holdToken, holdExpMs, davRedisLockKeyGraceMs)
	for _, cond := range conditions {
		if cond.Not || cond.Token == "" {
			continue
		}
		args = append(args, cond.Token)
	}

	ctx, cancel := context.WithTimeout(context.Background(), davRedisLockOpTimeout)
	defer cancel()

	raw, err := davRedisConfirmScript.Run(ctx, r.client, []string{r.key}, args...).StringSlice()
	if err != nil {
		return nil, fmt.Errorf("webdav: redis lock confirm failed: %w", err)
	}
	if len(raw) == 0 || raw[0] == "ERR_CONFIRM" {
		return nil, xwebdav.ErrConfirmationFailed
	}
	if raw[0] != "OK" {
		return nil, fmt.Errorf("webdav: unexpected redis lock confirm result: %v", raw)
	}

	var heldTokens []string
	for _, tok := range raw[1:] {
		if tok != "" {
			heldTokens = append(heldTokens, tok)
		}
	}

	var (
		hbCancel context.CancelFunc
		hbDone   chan struct{}
	)
	if len(heldTokens) > 0 {
		hbCtx, cancel := context.WithCancel(context.Background())
		hbCancel = cancel
		hbDone = make(chan struct{})
		hbInterval := r.holdTTL / 3
		if hbInterval < 10*time.Millisecond {
			hbInterval = 10 * time.Millisecond
		}
		startWall := time.Now()
		tokensCopy := append([]string(nil), heldTokens...)
		go func() {
			defer close(hbDone)
			ticker := time.NewTicker(hbInterval)
			defer ticker.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-ticker.C:
					curNow := now.Add(time.Since(startWall))
					renewArgs := make([]any, 0, 4+len(tokensCopy))
					renewArgs = append(
						renewArgs,
						curNow.UnixMilli(),
						holdToken,
						curNow.Add(r.holdTTL).UnixMilli(),
						davRedisLockKeyGraceMs,
					)
					for _, tok := range tokensCopy {
						renewArgs = append(renewArgs, tok)
					}
					rCtx, rCancel := context.WithTimeout(hbCtx, davRedisLockOpTimeout)
					renewed, rErr := davRedisRenewHoldScript.Run(rCtx, r.client, []string{r.key}, renewArgs...).Int64()
					rCancel()
					if hbCtx.Err() != nil {
						return
					}
					if rErr == nil && renewed == 0 {
						return
					}
				}
			}
		}()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			if hbCancel != nil {
				hbCancel()
				<-hbDone
			}
			if len(heldTokens) == 0 {
				return
			}
			relArgs := make([]any, 0, 1+len(heldTokens))
			relArgs = append(relArgs, holdToken)
			for _, tok := range heldTokens {
				relArgs = append(relArgs, tok)
			}
			relCtx, relCancel := context.WithTimeout(context.Background(), davRedisLockOpTimeout)
			_, _ = davRedisReleaseHoldScript.Run(relCtx, r.client, []string{r.key}, relArgs...).Result()
			relCancel()
		})
	}, nil
}

func (r *redisLockSystem) Refresh(now time.Time, token string, duration time.Duration) (xwebdav.LockDetails, error) {
	duration = r.clampDuration(duration)
	nowMs := now.UnixMilli()
	expMs := now.Add(duration).UnixMilli()

	ctx, cancel := context.WithTimeout(context.Background(), davRedisLockOpTimeout)
	defer cancel()

	raw, err := davRedisRefreshScript.Run(
		ctx,
		r.client,
		[]string{r.key},
		nowMs,
		token,
		expMs,
		strconv.FormatInt(duration.Nanoseconds(), 10),
		davRedisLockKeyGraceMs,
	).StringSlice()
	if err != nil {
		return xwebdav.LockDetails{}, fmt.Errorf("webdav: redis lock refresh failed: %w", err)
	}
	if len(raw) == 0 {
		return xwebdav.LockDetails{}, xwebdav.ErrNoSuchLock
	}
	switch raw[0] {
	case "ERR_NO_SUCH_LOCK":
		return xwebdav.LockDetails{}, xwebdav.ErrNoSuchLock
	case "ERR_LOCKED":
		return xwebdav.LockDetails{}, xwebdav.ErrLocked
	case "OK":
		if len(raw) < 4 {
			return xwebdav.LockDetails{}, fmt.Errorf("webdav: malformed redis lock refresh payload")
		}
		return xwebdav.LockDetails{
			Root:      raw[2],
			Duration:  duration,
			OwnerXML:  raw[3],
			ZeroDepth: raw[1] == "1",
		}, nil
	default:
		return xwebdav.LockDetails{}, fmt.Errorf("webdav: unexpected redis lock refresh result: %v", raw)
	}
}

func (r *redisLockSystem) Unlock(now time.Time, token string) error {
	ctx, cancel := context.WithTimeout(context.Background(), davRedisLockOpTimeout)
	defer cancel()

	res, err := davRedisUnlockScript.Run(ctx, r.client, []string{r.key}, now.UnixMilli(), token).Text()
	if err != nil {
		return fmt.Errorf("webdav: redis lock unlock failed: %w", err)
	}
	switch res {
	case "OK":
		return nil
	case "ERR_NO_SUCH_LOCK":
		return xwebdav.ErrNoSuchLock
	case "ERR_LOCKED":
		return xwebdav.ErrLocked
	default:
		return fmt.Errorf("webdav: unexpected redis lock unlock result: %s", res)
	}
}
