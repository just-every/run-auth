import { readFileSync } from 'node:fs';

const [command, ...args] = process.argv.slice(2);

function positiveInteger(value) {
  return Number.isSafeInteger(value) && value > 0;
}

if (command === 'count') {
  const [runner, expectedReports = '1'] = args;
  const results = readFileSync(0, 'utf8');
  if (runner === 'go') {
    // The verbose Go runner names each test and subtest as it starts.
    const count = [...results.matchAll(/^=== RUN +\S+/gm)].length;
    if (!count) throw new Error('Missing Go test results');
    console.log(count);
  } else if (runner === 'node') {
    // Each TAP summary counts the entries in its own command, including child tests.
    const reportCount = Number(expectedReports);
    if (!positiveInteger(reportCount)) throw new Error('Expected a positive number of Node test reports');
    const counts = [...results.matchAll(/^# tests (\d+)$/gm)].map(([, count]) => Number(count));
    if (counts.length !== reportCount || !counts.every(positiveInteger)) {
      throw new Error(`Expected ${expectedReports} Node test totals, found ${counts.join(', ') || 'none'}`);
    }
    console.log(counts.reduce((sum, count) => sum + count, 0));
  } else {
    throw new Error('Expected the node or go test runner');
  }
} else if (command === 'check') {
  const counts = args.map(count => /^\d+$/.test(count) ? Number(count) : NaN);
  if (!counts.length || !counts.every(positiveInteger)) throw new Error('Missing or invalid Verify shard test total');
  const total = counts.reduce((sum, count) => sum + count, 0);
  const { count, cap } = JSON.parse(readFileSync(new URL('../test-budget.json', import.meta.url), 'utf8'));
  if (!positiveInteger(count) || !positiveInteger(cap)) throw new Error('Invalid count or cap in test-budget.json');
  console.log(`Auth tests: ${total} (recorded ${count}, cap ${cap})`);
  if (total > cap) throw new Error('Auth test budget exceeded');
  if (total !== count) throw new Error('Update the test count in test-budget.json');
} else {
  throw new Error('Expected count or check');
}
