// Runs a "do the next N" database function until nothing is left or the time
// budget is used; the next run goes on from there. When the database cancels a
// statement for taking too long, it is tried again with a smaller N.

const TIMED_OUT = '57014'; // PostgreSQL: query_canceled
const MIN_BATCH = 25;

const isTimeout = (error) => error.code === TIMED_OUT || /statement timeout/i.test(error.message || '');

// step(batch) -> supabase-js result whose data is the number of rows done.
// onProgress(n) is called after each step, so work done before a failure is counted.
async function drain(step, { batchSize, maxBatches, budgetMs = 15000, onProgress }) {
  const stopAt = Date.now() + budgetMs;
  let batch = batchSize;
  for (let i = 0; i < maxBatches && Date.now() < stopAt; i += 1) {
    // eslint-disable-next-line no-await-in-loop
    const { data, error } = await step(batch);
    if (error) {
      if (!isTimeout(error) || batch <= MIN_BATCH) throw new Error(error.message);
      batch = Math.max(MIN_BATCH, Math.floor(batch / 4));
      continue; // eslint-disable-line no-continue
    }
    const n = Number(data) || 0;
    onProgress(n);
    if (n === 0) break;
  }
}

module.exports = { drain, isTimeout };
