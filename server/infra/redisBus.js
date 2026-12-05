import { config } from '../config.js';

let redisClient = null;
let redisStatus = { connected: false, mode: 'IN_PROCESS_MEMORY', lastError: null, eventsPublished: 0 };
const localRateCounters = new Map();

/**
 * Initialize live Redis 7 client (`ioredis`) for distributed Streams, Pub/Sub alerts, and multi-replica rate limiting.
 */
export async function initRedisBus() {
  const url = config.enterprise.redisUrl;
  if (!url) {
    redisStatus = { connected: false, mode: 'IN_PROCESS_MEMORY', lastError: null, eventsPublished: 0 };
    return null;
  }

  try {
    const { default: Redis } = await import('ioredis');
    redisClient = new Redis(url, {
      maxRetriesPerRequest: 2,
      connectTimeout: 3500,
      lazyConnect: true,
    });

    await redisClient.connect();
    await redisClient.ping();
    redisStatus = { connected: true, mode: 'REDIS_7_LIVE', lastError: null, eventsPublished: 0 };
    console.log('[SentinalX Redis] Connected to Redis 7 Streams & Pub/Sub.');
    return redisClient;
  } catch (err) {
    redisStatus = { connected: false, mode: 'REDIS_FALLBACK_MEMORY', lastError: err.message, eventsPublished: 0 };
    console.warn('[SentinalX Redis] Could not connect to Redis, using in-process memory fallback:', err.message);
    redisClient = null;
    return null;
  }
}

/**
 * Publish a real-time security event to Redis Streams (`sentinalx:events`) & per-tenant Pub/Sub channel.
 */
export async function publishSecurityEvent(orgId, eventType, payload) {
  redisStatus.eventsPublished += 1;
  const serialized = JSON.stringify({ orgId, eventType, timestamp: new Date().toISOString(), ...payload });

  if (!redisClient || !redisStatus.connected) {
    return { published: false, mode: redisStatus.mode };
  }

  try {
    await Promise.all([
      redisClient.xadd('sentinalx:events', 'MAXLEN', '~', '100000', '*', 'orgId', orgId, 'type', eventType, 'data', serialized),
      redisClient.publish(`sentinalx:alerts:${orgId}`, serialized),
    ]);
    return { published: true, mode: 'REDIS_7_LIVE' };
  } catch (err) {
    return { published: false, mode: 'REDIS_ERROR', error: err.message };
  }
}

/**
 * Distributed fixed-window rate limiter backed by atomic Redis INCR/EXPIRE (falls back cleanly to memory).
 */
export async function checkDistributedRateLimit(key, maxRequests = 120, windowSeconds = 60) {
  if (redisClient && redisStatus.connected) {
    try {
      const rKey = `sx:rl:${key}`;
      const count = await redisClient.incr(rKey);
      if (count === 1) await redisClient.expire(rKey, windowSeconds);
      return { allowed: count <= maxRequests, count, limit: maxRequests, store: 'REDIS' };
    } catch {
      // fall through to memory
    }
  }

  const now = Date.now();
  const entry = localRateCounters.get(key);
  if (!entry || now > entry.resetAt) {
    localRateCounters.set(key, { count: 1, resetAt: now + windowSeconds * 1000 });
    return { allowed: true, count: 1, limit: maxRequests, store: 'MEMORY' };
  }
  entry.count += 1;
  return { allowed: entry.count <= maxRequests, count: entry.count, limit: maxRequests, store: 'MEMORY' };
}

export async function getRedisHealth() {
  if (!redisClient) return redisStatus;
  try {
    const t0 = Date.now();
    await redisClient.ping();
    return { ...redisStatus, connected: true, latencyMs: Date.now() - t0 };
  } catch (err) {
    return { ...redisStatus, connected: false, lastError: err.message };
  }
}
