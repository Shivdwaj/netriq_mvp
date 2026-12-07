import { Ratelimit } from "@upstash/ratelimit";
import { redis } from "./redis.ts";

const ephemeralCache = new Map<string, number>();

/**
 * Shared sliding-window rate limiter backed by Upstash Redis.
 * Uses an in-memory ephemeral cache to block already-throttled identifiers
 * without extra Redis round trips.
 */
export const ratelimit = new Ratelimit({
  redis,
  limiter: Ratelimit.slidingWindow(60, "1 m"),
  analytics: true,
  prefix: "netriq:rl",
  ephemeralCache,
});

export default ratelimit;
