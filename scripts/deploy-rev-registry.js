#!/usr/bin/env node
// Deploy the BYOID REV proof registry to one writable rholo network.
//
// Usage:
//   RHOLO_URL=https://playground.rhobot.net node scripts/deploy-rev-registry.js
//   node scripts/deploy-rev-registry.js https://testnet.rhobot.net
//   node scripts/deploy-rev-registry.js <url> --reinstall   # the chain was reset
//
// It probes the recorded URI first. It installs only when there is none, when
// the URI resolves to nothing, or when the chain's genesis has changed. A probe
// or install that does not settle keeps the recorded URI and exits non-zero.
//
// History is read-only; the script reports it and exits without writing.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { RholoClient } from '../src/rholo.js';
import { loadOrCreateDeployerKey } from '../src/store.js';
import { installedUri, probeVerdict, readProgram } from '../public/rev-registry.js';
import { REV_REGISTRY_URIS } from '../public/rev-registry-uris.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const contractPath = path.join(root, 'contracts', 'rev-proof-registry.rho');
const deploymentsPath = path.join(root, 'contracts', 'deployments.json');
const urisPath = path.join(root, 'public', 'rev-registry-uris.js');
// A valid REV address that no one publishes for, used only to probe.
const PROBE_ADDRESS = '1111AtahZeefej4tvVR6ti9TJtv8yxLebT31SCEVDCKMNikBk5r3g';
const url = String(
  process.argv.slice(2).find((arg) => !arg.startsWith('--')) || process.env.RHOLO_URL || 'https://playground.rhobot.net',
).replace(/\/+$/, '');

const deployer = await loadOrCreateDeployerKey(
  path.join(root, 'data', 'deployer-key.json'),
  process.env.RHOLO_DEPLOYER_PRIVATE_KEY || null,
);
const client = new RholoClient({
  url,
  faucet: true,
  deployerKey: deployer,
  needsFaucet: true,
  phloLimit: 5_000_000,
  phloPrice: 1,
  deployWaitMs: 90_000,
  logger: console,
});

// Ask the recorded registry for a card that does not exist. The verdict is
// 'ok', 'missing' (the URI resolves to nothing) or 'unknown' (see probeVerdict
// in public/rev-registry.js). Only 'missing' justifies a new install: a probe
// that timed out says nothing about the registry, and replacing a working
// registry with a fresh, empty one would drop every card indexed in it.
async function probe(uri) {
  try {
    const submitted = await client.submitDeploy(readProgram(uri, PROBE_ADDRESS));
    const executed = await client.waitForDeploy(submitted.deployId, { timeoutMs: 30_000 });
    return probeVerdict(executed);
  } catch (error) {
    console.warn(`[registry] probe failed: ${error.message}`);
    return 'unknown';
  }
}

function existingDeployments() {
  return fs.existsSync(deploymentsPath) ? JSON.parse(fs.readFileSync(deploymentsPath, 'utf8')) : {};
}

const network = await client.network().catch(() => null);
const capabilities = await client.getCapabilities().catch(() => null);
if (capabilities && capabilities.faucet === false && capabilities.proposeOnDeploy === false) {
  console.log(
    `[registry] ${url} (${network?.networkId || 'unknown'}) is read-only; no contract deployed.`,
  );
  process.exit(0);
}

console.log(
  `[registry] ${url} network=${network?.networkId || 'unknown'} shard=${network?.shardId || 'unknown'}`,
);
const recordedUri = REV_REGISTRY_URIS[url] || null;
let uri = recordedUri;
let status = 'existing';
let deployId = null;
let blockNumber = null;
let error = null;

// A recorded URI belongs to the chain it was installed on. When the chain's
// genesis has changed since (a reset), the URI is gone with it. --reinstall
// says the same thing by hand, for an operator who knows the chain was reset.
const previousRecord = existingDeployments()[url] || {};
const reset =
  process.argv.includes('--reinstall') ||
  Boolean(previousRecord.genesisHash && network?.genesisHash && previousRecord.genesisHash !== network.genesisHash);
if (recordedUri && reset) console.log(`[registry] the chain was reset since ${recordedUri} was recorded`);
const verdict = !recordedUri || reset ? 'missing' : await probe(recordedUri);
if (verdict === 'ok') {
  console.log(`[registry] v2 registry already answers at ${uri}`);
} else if (verdict === 'unknown') {
  // Keep the last-known-good URI and say so; do not install over it.
  status = 'unknown';
  error = `the probe of ${recordedUri} did not settle; kept that URI. Run again once the node is healthy.`;
  console.warn(`[registry] ${error}`);
  process.exitCode = 1;
} else {
  if (recordedUri) console.log(`[registry] ${recordedUri} is not installed on this chain`);
  uri = null;
  const source = fs.readFileSync(contractPath, 'utf8');
  console.log(`[registry] installing ${source.length} byte Rholang contract…`);
  try {
    const submitted = await client.submitDeploy(source);
    deployId = submitted.deployId;
    const executed = await client.waitForDeploy(submitted.deployId);
    if (executed.state === 'success' && executed.block) {
      blockNumber = executed.block.blockNumber ?? null;
      const installed = installedUri(executed.result);
      if (!installed) throw new Error('the install deploy did not answer a registry URI');
      const check = await probe(installed);
      if (check !== 'ok') {
        // Recorded so the next run probes it rather than installing again.
        uri = installed;
        status = 'unknown';
        error = `installed at ${installed} in block ${blockNumber}, but its probe was ${check}`;
        process.exitCode = 1;
        console.warn(`[registry] ${error}`);
      } else {
        uri = installed;
        status = 'deployed';
        console.log(`[registry] installed at ${uri} in block ${blockNumber}`);
      }
    } else if (executed.state === 'error') {
      throw new Error(`contract deploy failed: ${executed.error || 'error'}`);
    } else {
      // Sent but not settled: it may still land. Record its deploy id and do
      // not send another; the next run can look it up.
      status = 'unknown';
      error = `install deploy ${deployId} has not settled (${executed.error || executed.state}); it may still land`;
      process.exitCode = 1;
      console.warn(`[registry] ${error}`);
    }
  } catch (caught) {
    status = 'unavailable';
    error = caught.message;
    process.exitCode = 1;
    console.warn(`[registry] contract unavailable on this network: ${error}`);
  }
}

// The client's URI file and deployments.json always say the same thing.
if ((uri || null) !== recordedUri) {
  const uris = { ...REV_REGISTRY_URIS };
  if (uri) uris[url] = uri;
  else delete uris[url];
  const body = JSON.stringify(uris, null, 2);
  const text = fs.readFileSync(urisPath, 'utf8');
  fs.writeFileSync(
    urisPath,
    text.replace(/export const REV_REGISTRY_URIS = [\s\S]*?;\n/, `export const REV_REGISTRY_URIS = ${body};\n`),
  );
  console.log(`[registry] wrote ${path.relative(root, urisPath)}`);
}

const existing = existingDeployments();
const previous = existing[url] || {};
existing[url] = {
  ...previous,
  url,
  contract: 'contracts/rev-proof-registry.rho',
  version: 2,
  uri: uri || null,
  status,
  error,
  // A new install (or a reset) replaces the old record's deploy and block.
  deployId: verdict === 'missing' ? deployId : deployId || previous.deployId || null,
  blockNumber: verdict === 'missing' ? blockNumber : blockNumber ?? previous.blockNumber ?? null,
  genesisHash: network?.genesisHash || previous.genesisHash || null,
  networkId: network?.networkId || previous.networkId || null,
  shardId: network?.shardId || previous.shardId || null,
  checkedAt: new Date().toISOString(),
};
fs.mkdirSync(path.dirname(deploymentsPath), { recursive: true });
fs.writeFileSync(deploymentsPath, `${JSON.stringify(existing, null, 2)}\n`);
console.log(`[registry] wrote ${path.relative(root, deploymentsPath)}`);
