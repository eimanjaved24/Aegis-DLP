// ueba-evaluate.js
// Run with: node scripts/ueba-evaluate.js [options]     (from manager/server)
//
// Measures how well the UEBA anomaly detector (Round 1 statistics + Round 2
// thresholds) separates anomalous days from normal ones: false negatives
// (missed anomalies), false positives (false alarms), and how that trades off
// against the thresholds. No server, database or network is involved.
//
//   node scripts/ueba-evaluate.js                       all synthetic scenarios, 10 seeds
//   node scripts/ueba-evaluate.js --scenario sparse     one scenario
//   node scripts/ueba-evaluate.js --seeds 20 --users 400
//   node scripts/ueba-evaluate.js --json                machine-readable output
//   node scripts/ueba-evaluate.js --csv data.csv --train-days 20
//
// Synthetic scenarios (see scripts/ueba-eval/datasets.js) show how the
// methods behave under stated assumptions. They are NOT evidence about real
// users. For that, run --csv on labelled daily counts (user_id,day,value,label
// with label 0/1), e.g. derived from CERT r6.2. Per user the first
// --train-days rows form the baseline and the rest are scored.

'use strict';

const fs = require('node:fs');
const { SCENARIOS, parseCsvDataset } = require('./ueba-eval/datasets');
const { runScenario, runDataset, formatReport } = require('./ueba-eval/evaluate');

function parseArgs(argv) {
  const args = { scenario: 'all', seeds: 10, users: 200, trainDays: 20, testDays: 40, csv: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) throw new Error(`${flag} needs a value`);
      return argv[i];
    };
    const integer = (value) => {
      const n = Number(value);
      if (!Number.isInteger(n) || n < 1) throw new Error(`${flag} must be a positive integer`);
      return n;
    };
    if (flag === '--scenario') args.scenario = next();
    else if (flag === '--seeds') args.seeds = integer(next());
    else if (flag === '--users') args.users = integer(next());
    else if (flag === '--train-days') args.trainDays = integer(next());
    else if (flag === '--test-days') args.testDays = integer(next());
    else if (flag === '--csv') args.csv = next();
    else if (flag === '--json') args.json = true;
    else throw new Error(`unknown option: ${flag}`);
  }
  if (args.scenario !== 'all' && !SCENARIOS[args.scenario]) {
    throw new Error(`unknown scenario "${args.scenario}"; choose one of: all, ${Object.keys(SCENARIOS).join(', ')}`);
  }
  return args;
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[ueba-evaluate] ${err.message}`);
    process.exitCode = 1;
    return;
  }

  let results;
  let header;
  if (args.csv) {
    const { dataset, skippedUsers } = parseCsvDataset(fs.readFileSync(args.csv, 'utf8'), { trainDays: args.trainDays });
    results = [runDataset(dataset, {})];
    header = `UEBA detection quality on ${args.csv} (baseline = first ${args.trainDays} rows per user; ${skippedUsers} users skipped for too few rows)`;
  } else {
    const seeds = Array.from({ length: args.seeds }, (_, i) => i + 1);
    const names = args.scenario === 'all' ? Object.keys(SCENARIOS) : [args.scenario];
    results = names.map((name) => runScenario(name, { seeds, users: args.users, trainDays: args.trainDays, testDays: args.testDays }));
    header =
      `UEBA detection quality on SYNTHETIC data: ${args.seeds} seeds x ${args.users} users, ` +
      `${args.trainDays} baseline days + ${args.testDays} scored days each. Default thresholds.\n` +
      'Synthetic results show behaviour under stated assumptions, not performance on real users.';
  }

  if (args.json) console.log(JSON.stringify(results, null, 2));
  else console.log(formatReport(results, header));
}

main();
