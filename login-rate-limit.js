const windowMs = 10 * 60 * 1000;
const maxFailures = 3;

const isRateLimited = (store, key, now = Date.now()) => {
  const entry = store.get(key);
  if (!entry) return false;
  if (now - entry.startedAt >= windowMs) {
    store.delete(key);
    return false;
  }
  return entry.count >= maxFailures;
};

const recordFailure = (store, key, now = Date.now()) => {
  const entry = store.get(key);
  if (!entry || now - entry.startedAt >= windowMs) {
    store.set(key, { startedAt: now, count: 1 });
    return;
  }
  entry.count += 1;
};

const clearFailures = (store, key) => store.delete(key);

module.exports = { isRateLimited, recordFailure, clearFailures };
