/**
 * Per-device and per-route sliding window rate limiter backed by Durable Object SQLite storage.
 */

export const RATE_LIMIT_POLICIES = {
  'auth:challenge': { maxRequests: 15, windowMs: 60_000 },
  'auth:verify': { maxRequests: 15, windowMs: 60_000 },
  'invites:create': { maxRequests: 20, windowMs: 60_000 },
  'invites:redeem': { maxRequests: 20, windowMs: 60_000 },
  'invites:revoke': { maxRequests: 20, windowMs: 60_000 },
  'messages:post': { maxRequests: 60, windowMs: 60_000 },
  'messages:get': { maxRequests: 120, windowMs: 60_000 },
  'media:post': { maxRequests: 20, windowMs: 60_000 },
  'media:get': { maxRequests: 60, windowMs: 60_000 },
  'ws:ticket': { maxRequests: 30, windowMs: 60_000 },
  'push:write': { maxRequests: 20, windowMs: 60_000 },
  'prekeys:upload': { maxRequests: 20, windowMs: 60_000 },
  'prekeys:claim': { maxRequests: 60, windowMs: 60_000 },
};

export function checkRateLimit(sql, scopeKey, policyName, now = Date.now()) {
  const policy = RATE_LIMIT_POLICIES[policyName] ?? { maxRequests: 60, windowMs: 60_000 };
  const bucketKey = `${policyName}:${scopeKey}`;
  const windowStartCutoff = now - policy.windowMs;

  // Prune expired buckets opportunistically
  sql.exec('DELETE FROM rate_limits WHERE window_start < ?', windowStartCutoff);

  const rows = sql
    .exec('SELECT count, window_start FROM rate_limits WHERE bucket_key = ?', bucketKey)
    .toArray();

  if (rows.length === 0) {
    sql.exec(
      'INSERT INTO rate_limits (bucket_key, count, window_start) VALUES (?, ?, ?)',
      bucketKey,
      1,
      now
    );
    return { allowed: true, remaining: policy.maxRequests - 1, retryAfterSec: 0 };
  }

  const row = rows[0];
  if (row.window_start < windowStartCutoff) {
    sql.exec(
      'UPDATE rate_limits SET count = 1, window_start = ? WHERE bucket_key = ?',
      now,
      bucketKey
    );
    return { allowed: true, remaining: policy.maxRequests - 1, retryAfterSec: 0 };
  }

  if (row.count >= policy.maxRequests) {
    const retryAfterMs = Math.max(1000, row.window_start + policy.windowMs - now);
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.ceil(retryAfterMs / 1000),
    };
  }

  sql.exec('UPDATE rate_limits SET count = count + 1 WHERE bucket_key = ?', bucketKey);
  return {
    allowed: true,
    remaining: Math.max(0, policy.maxRequests - (row.count + 1)),
    retryAfterSec: 0,
  };
}
