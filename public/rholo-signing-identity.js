// Shared by the browser and Node clients. These public destinations are
// independently reviewed chain identities, not values trusted on first use:
// Testnet: rholo#729; Playground: contracts/deployments.json (2026-12-24)
// and the genesis-bound faucet signature fixture in test/rholo.test.js.
const TESTNET = Object.freeze({
  networkId: 'testnet-b8ff68fc33437e42',
  shardId: '/testnet',
  genesisHash: 'b8ff68fc33437e42528a340d8e69b13ccc4fc6be25b6bb8848362d7e77e38919',
});
const PLAYGROUND = Object.freeze({
  networkId: 'playground',
  shardId: '/playground',
  genesisHash: '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe',
});
const PUBLIC = new Map([
  ['https://testnet.rhobot.net', TESTNET],
  ['https://playground.rhobot.net', PLAYGROUND],
  ['https://rnodeapi.rhobot.net', PLAYGROUND],
]);
const HASH = /^[0-9a-f]{64}$/i;

export async function readSigningIdentity(url, configuredShard, getJson) {
  const destination = new URL(url);
  const host = destination.hostname;
  const pin = PUBLIC.get(url);
  if (!['http:', 'https:'].includes(destination.protocol) ||
      destination.username || destination.password || destination.search || destination.hash ||
      (['testnet.rhobot.net', 'playground.rhobot.net', 'rnodeapi.rhobot.net'].includes(host) && !pin)) {
    throw new Error('unreviewed signing destination');
  }
  const status = await getJson('/api/v1/status');
  if (!status || typeof status.networkId !== 'string' || !status.networkId ||
      typeof status.shardId !== 'string' || !status.shardId ||
      (configuredShard != null && configuredShard !== status.shardId) ||
      !Number.isSafeInteger(status.latestBlockNumber) || status.latestBlockNumber < 0) {
    throw new Error('invalid signing network or primary shard');
  }
  if (pin && (pin.networkId !== status.networkId || pin.shardId !== status.shardId)) {
    throw new Error('public network or shard differs from reviewed identity');
  }
  const topology = await getJson('/api/v1/shards');
  const rows = Array.isArray(topology?.shards)
    ? topology.shards.filter((entry) => entry?.shardId === status.shardId) : [];
  if (topology?.primaryShard !== status.shardId || rows.length !== 1 ||
      rows[0].primary !== true || typeof rows[0].genesisHash !== 'string' ||
      !HASH.test(rows[0].genesisHash)) {
    throw new Error('missing or ambiguous D-1 primary shard genesis');
  }
  const zero = await getJson('/api/blocks/0/0');
  if (!Array.isArray(zero) || zero.length !== 1 || zero[0]?.blockNumber !== 0 ||
      zero[0].shardId !== status.shardId || typeof zero[0].blockHash !== 'string' ||
      !HASH.test(zero[0].blockHash) ||
      zero[0].blockHash.toLowerCase() !== rows[0].genesisHash.toLowerCase()) {
    throw new Error('topology and height-zero genesis disagree');
  }
  const genesisHash = zero[0].blockHash.toLowerCase();
  // A custom endpoint explicitly reporting public Testnet still has to match
  // the reviewed genesis. Other local/custom chains can have their own genesis.
  const expected = pin || (status.networkId === TESTNET.networkId ? TESTNET : null);
  if (expected && (expected.genesisHash !== genesisHash || expected.shardId !== status.shardId)) {
    throw new Error('public genesis differs from reviewed identity');
  }
  return Object.freeze({
    url,
    networkId: status.networkId,
    shardId: status.shardId,
    latestBlockNumber: status.latestBlockNumber,
    genesisHash,
  });
}

export function sameSigningChain(a, b) {
  return ['url', 'networkId', 'shardId', 'genesisHash'].every((key) => a[key] === b[key]);
}
