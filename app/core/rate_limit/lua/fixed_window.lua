-- Atomic fixed-window rate limiter for AgentGuard (Week 7 Step 7E).
-- KEYS[1]: versioned, HMAC-hashed rate-limit key
-- ARGV[1]: positive integer limit
-- ARGV[2]: positive integer window_seconds
-- Returns: {allowed (0|1), current_count, ttl_seconds}

local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])

if not limit or limit <= 0 or math.floor(limit) ~= limit then
    return redis.error_reply("INVALID_LIMIT")
end
if not window or window <= 0 or math.floor(window) ~= window then
    return redis.error_reply("INVALID_WINDOW")
end

local current = redis.call("INCR", KEYS[1])
if current == 1 then
    redis.call("EXPIRE", KEYS[1], window)
end

local ttl = redis.call("TTL", KEYS[1])
if ttl < 0 then
    redis.call("EXPIRE", KEYS[1], window)
    ttl = window
end

local allowed = 0
if current <= limit then
    allowed = 1
end

return {allowed, current, ttl}
