import { DEFAULT_PQ_KEYS_URL, fetchPqKeyset } from '../src/pq-receipt.mjs';

const url = process.argv.includes('--url')
  ? process.argv[process.argv.indexOf('--url') + 1]
  : (process.env.PQ_KEYS_URL || DEFAULT_PQ_KEYS_URL);

const verified = await fetchPqKeyset(url);
console.log(JSON.stringify({ url, ...verified }, null, 2));
