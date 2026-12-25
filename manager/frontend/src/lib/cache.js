// Last answers of the console's reads, kept in memory only (never in browser
// storage: these are security events). Pages show the last answer at once and
// always fetch a new one, so a slow connection does not mean an empty page.
const MAX_ENTRIES = 80;
const answers = new Map();
let generation = 0;

export const recall = (key) => answers.get(key);

// `since`: the generation when the read started. A read that began before the
// cache was cleared (a change was saved, or the user changed) is not kept.
export function remember(key, value, since = generation) {
  if (since !== generation) return;
  answers.delete(key);
  answers.set(key, value);
  if (answers.size > MAX_ENTRIES) answers.delete(answers.keys().next().value);
}

export const cacheGeneration = () => generation;

export function clearCache() {
  generation += 1;
  answers.clear();
}

// Runs apply(result) with the last answer now, if there is one, and again with
// the new one. `request` comes from lib/api.js, which sets `.cached`.
export function cachedFirst(request, apply) {
  if (request.cached !== undefined) apply(request.cached);
  return request.then(apply);
}

// Promise.all for reads: `.cached` is set when every read has a last answer.
export function allReads(requests) {
  const all = Promise.all(requests);
  const last = requests.map((r) => r.cached);
  if (last.every((v) => v !== undefined)) all.cached = last;
  return all;
}
