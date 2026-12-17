import { ALL_PQ_KEYS_URLS, fetchAllPqKeysets, fetchPqKeyset } from '../src/pq-receipt.mjs';

const explicitUrl = process.argv.includes('--url')
  ? process.argv[process.argv.indexOf('--url') + 1]
  : process.env.PQ_KEYS_URL;

if (explicitUrl) {
  const verified = await fetchPqKeyset(explicitUrl);
  console.log(JSON.stringify({ url: explicitUrl, ...verified }, null, 2));
} else {
  const summary = await fetchAllPqKeysets(ALL_PQ_KEYS_URLS);
  console.log(JSON.stringify(summary, null, 2));
}
