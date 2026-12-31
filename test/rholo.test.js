import test from 'node:test';
import assert from 'node:assert/strict';

import { blake2b } from '@noble/hashes/blake2b';
import { secp256k1 } from '@noble/curves/secp256k1';

import {
  deployerFromPrivateKey,
  deploySigningPreimage,
  encodeDeployData,
  revAddressFromPublicKey,
  signDeployData,
} from '../src/crypto.js';
import * as web from '../public/rholo-web.js';
import {
  decodeDataValues,
  makeAnchorTerm,
  parseDeployStatus,
  RholoClient,
} from '../src/rholo.js';

const DEVNET_KEY = 'a68a6e6cca30f81bd24a719f3145d20e8424bd7b396309b0708a16c7d8000b76';
const DEVNET_ADDRESS = '11112VYAt8rUGNRRZX3eJdgagaAhtWTK8Js7F7X5iqddMVqyDTtYau';

test('REV address derivation matches the rholo devnet fixture', () => {
  const deployer = deployerFromPrivateKey(DEVNET_KEY);
  assert.equal(deployer.address, DEVNET_ADDRESS);
  assert.equal(deployer.publicKeyHex.length, 130);
  assert.equal(deployer.publicKeyHex.slice(0, 2), '04');
  assert.equal(revAddressFromPublicKey(Buffer.from(deployer.publicKeyHex, 'hex')), DEVNET_ADDRESS);
});

test('DeployDataProto encoding is the deterministic protobuf byte sequence', () => {
  const encoded = encodeDeployData({
    term: '1+1',
    timestamp: 1,
    phloPrice: 1,
    phloLimit: 2,
    validAfterBlockNumber: 0,
    shardId: '/root',
  });
  assert.equal(
    Buffer.from(encoded).toString('hex'),
    // validAfterBlockNumber = 0 is left out, as prost leaves it out.
    '1203312b311801380140025a052f726f6f74',
  );
});

// A faucet drip the playground node signed itself (block 1 after its
// 2026-12-17 reset), so these bytes are what rholo verifies today.
const PLAYGROUND_GENESIS = '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe';
const PLAYGROUND_DRIP = {
  deployer:
    '0432fe20207afaec3c20d2efccfb76906008c5888be375d7abb4b4396250a97e01de2b9b9cd4096410ef61622c6afedece9ab0c6491cb78e0371d7e5bf8c0c5dbb',
  sig: '3045022100b28591a9b22bcf17096ef3f9da2c4efad0571da3684a0a3fa59ce9f603e53be1022031cd62026b9492af00d8ebef97014e7ac357e0eb82c6bd74c0be5382dbce6d91',
  data: {
    term:
      'new revVault(`rho:rchain:revVault`), deployerId(`rho:rchain:deployerId`), resultCh in {\n' +
      '  revVault!("transfer", *deployerId, "11112HguBEdoZkXsa4ULZMRTujeGAWx5JiD2EPFKZUtBWvZZn9T3Dc", 30000000, *resultCh) |\n' +
      '  for (_ <- resultCh) { Nil }\n}',
    timestamp: 1797525113362,
    phloPrice: 1,
    phloLimit: 1000000,
    validAfterBlockNumber: 1,
    shardId: '/playground',
  },
};

const topologyFor = (shardId, genesisHash) => ({primaryShard:shardId,shards:[{shardId,primary:true,genesisHash}]});
const zeroFor = (shardId, blockHash) => [{blockNumber:0,shardId,blockHash}];

const verifies = (preimage, { sig, deployer }) =>
  secp256k1.verify(secp256k1.Signature.fromDER(sig), blake2b(preimage, { dkLen: 32 }), deployer, {
    lowS: false,
  });

test('a deploy signature is bound to the chain genesis (rholo D-1)', () => {
  for (const preimage of [deploySigningPreimage, web.deploySigningPreimage]) {
    assert.ok(verifies(preimage(PLAYGROUND_DRIP.data, PLAYGROUND_GENESIS), PLAYGROUND_DRIP));
    assert.ok(!verifies(preimage(PLAYGROUND_DRIP.data, null), PLAYGROUND_DRIP));
    assert.ok(!verifies(preimage(PLAYGROUND_DRIP.data, '08'.repeat(32)), PLAYGROUND_DRIP));
  }
});

test('signDeployData signs the domain-bound preimage, server and browser alike', () => {
  const data = { ...PLAYGROUND_DRIP.data, timestamp: 1 };
  const deployer = deployerFromPrivateKey(DEVNET_KEY);
  for (const sign of [signDeployData, web.signDeployData]) {
    assert.throws(() => sign(data, DEVNET_KEY), /D-1 signing requires/);
    assert.throws(() => sign(data, DEVNET_KEY, {genesisHash:'zz'.repeat(32)}), /D-1 signing requires/);
    const signed = sign(data, DEVNET_KEY, { genesisHash: PLAYGROUND_GENESIS });
    assert.ok(
      verifies(deploySigningPreimage(data, PLAYGROUND_GENESIS), {
        sig: signed.signatureHex,
        deployer: deployer.publicKeyHex,
      }),
    );
  }
});

test('makeAnchorTerm emits a safe public-name send', () => {
  assert.equal(makeAnchorTerm('byoid:did:zabc', 'aGVsbG8'), '@"byoid:did:zabc"!("aGVsbG8")');
  assert.throws(() => makeAnchorTerm('bad name', 'aGVsbG8'), /invalid anchor name/);
  assert.throws(() => makeAnchorTerm('byoid:did:zabc', 'not/base64'), /invalid anchor value/);
});

test('decodeDataValues unwraps ExprString and ExprBytes', () => {
  assert.deepEqual(
    decodeDataValues([
      { ExprString: { data: 'hello' } },
      { ExprBytes: { data: Buffer.from('world').toString('hex') } },
      { ExprInt: { data: 1 } },
    ]),
    ['hello', 'world'],
  );
});

test('parseDeployStatus understands every tag on the evidence ladder', () => {
  assert.equal(parseDeployStatus({ NotProcessed: { status: 'in pool' } }).state, 'pending');
  const success = parseDeployStatus({
    ProcessedWithSuccess: { deployResult: [], block: { blockNumber: 7 } },
  });
  assert.equal(success.state, 'success');
  assert.equal(success.block.blockNumber, 7);
  const failure = parseDeployStatus({ ProcessedWithError: { deployError: 'boom' } });
  assert.equal(failure.state, 'error');
  assert.equal(failure.error, 'boom');
});

test('RholoClient climbs the evidence ladder and observes the anchor', async () => {
  const deployer = deployerFromPrivateKey(DEVNET_KEY);
  const faucetDeployId = 'cd'.repeat(70);
  const anchorDeployId = 'ab'.repeat(70);
  const block = {
    blockHash: '11'.repeat(32),
    blockNumber: 11,
    preStateHash: '22'.repeat(32),
    postStateHash: '33'.repeat(32),
  };
  const value = Buffer.from('hello').toString('base64url');
  let deployed = false;
  const calls = [];

  const mockFetch = async (url, init = {}) => {
    const path = new URL(url).pathname;
    calls.push(path);
    const json = (body, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (path === '/api/v1/status') {
      return json({
        networkId: 'playground',
        shardId: '/playground',
        latestBlockNumber: 10,
        autopropose: false,
        proposeOnDeploy: true,
        devMode: true,
      });
    }
    if (path === '/api/v1/shards') return json(topologyFor('/playground', PLAYGROUND_GENESIS));
    if (path === '/api/blocks/0/0') return json(zeroFor('/playground', PLAYGROUND_GENESIS));
    if (path === '/api/v1/faucet') {
      return json({ deployId: faucetDeployId, status: 'pending' });
    }
    if (path === `/api/v1/deploy-status/${faucetDeployId}`) {
      return json({
        ProcessedWithSuccess: {
          deployResult: [],
          block: { blockHash: '44'.repeat(32), blockNumber: 9 },
        },
      });
    }
    if (path === '/api/v1/deploy') {
      deployed = true;
      const body = JSON.parse(init.body);
      assert.equal(body.data.shardId, '/playground');
      assert.equal(body.sigAlgorithm, 'secp256k1');
      assert.equal(body.signature.length > 100, true);
      return new Response(JSON.stringify(`Success!\nDeployId is: ${anchorDeployId}`), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (path === `/api/v1/deploy-status/${anchorDeployId}`) {
      return json({ ProcessedWithSuccess: { deployResult: [], block } });
    }
    if (path === '/api/v1/data-at-name-by-block-hash') {
      const body = JSON.parse(init.body);
      assert.equal(body.name.ExprString.data, 'byoid:did:test');
      assert.equal(body.blockHash, block.blockHash);
      return json({ expr: [{ ExprString: { data: value } }], block });
    }
    return json({ error: 'unexpected path' }, 500);
  };

  const client = new RholoClient({
    url: 'https://playground.invalid',
    deployerKey: deployer,
    needsFaucet: true,
    faucet: true,
    fetchImpl: mockFetch,
    logger: { info: () => {}, warn: () => {} },
  });

  const progress = [];
  const receipt = await client.anchorValue('byoid:did:test', value, {
    onProgress: (event) => progress.push(event.step),
  });
  assert.equal(deployed, true);
  assert.equal(receipt.visible, true);
  assert.equal(receipt.blockNumber, 11);
  assert.equal(receipt.deployId, anchorDeployId);
  assert.deepEqual(progress, ['submitting', 'submitted', 'executed', 'included', 'observed']);
  assert.equal(calls.includes('/api/v1/faucet'), true);
});

test('RholoClient surface errors retain their code and status', async () => {
  const deployer = deployerFromPrivateKey(DEVNET_KEY);
  const client = new RholoClient({
    url: 'https://playground.invalid',
    deployerKey: deployer,
    needsFaucet: false,
    faucet: true,
    fetchImpl: async () =>
      new Response(JSON.stringify({ error: 'down' }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      }),
    logger: { info: () => {}, warn: () => {} },
  });
  await assert.rejects(client.getStatus(), (error) => {
    assert.equal(error.code, 'http');
    assert.equal(error.status, 503);
    assert.equal(error.retryable, true);
    return true;
  });
});

test('RholoWebClient marks a deploy POST with no HTTP answer as maybe submitted, keeping its signature', async () => {
  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const client = new web.RholoWebClient({
    url: 'https://playground.invalid',
    faucet: false,
    deployer: { privateKeyHex: DEVNET_KEY },
    logger: { info: () => {}, warn: () => {} },
    fetchImpl: async (url) => {
      const path = new URL(url).pathname;
      if (path === '/api/v1/status') {
        return json({ networkId: 'playground', shardId: '/playground', latestBlockNumber: 10, devMode: true });
      }
      if (path === '/api/v1/shards') return json(topologyFor('/playground', PLAYGROUND_GENESIS));
      if (path === '/api/blocks/0/0') return json(zeroFor('/playground', PLAYGROUND_GENESIS));
      if (path === '/api/v1/deploy') throw new TypeError('socket hang up');
      return json({ error: 'unexpected path' }, 500);
    },
  });
  await assert.rejects(client.submitDeploy('Nil'), (error) => {
    assert.equal(error.code, 'network');
    assert.equal(error.maybeSubmitted, true);
    assert.match(error.deployId, /^[0-9a-f]{100,}$/);
    return true;
  });
});

test('RholoWebClient does not mark a deploy the node answered with an HTTP error', async () => {
  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const client = new web.RholoWebClient({
    url: 'https://playground.invalid',
    faucet: false,
    deployer: { privateKeyHex: DEVNET_KEY },
    logger: { info: () => {}, warn: () => {} },
    fetchImpl: async (url) => {
      const path = new URL(url).pathname;
      if (path === '/api/v1/status') {
        return json({ networkId: 'playground', shardId: '/playground', latestBlockNumber: 10, devMode: true });
      }
      if (path === '/api/v1/shards') return json(topologyFor('/playground', PLAYGROUND_GENESIS));
      if (path === '/api/blocks/0/0') return json(zeroFor('/playground', PLAYGROUND_GENESIS));
      if (path === '/api/v1/deploy') return json({ error: 'bad signature' }, 400);
      return json({ error: 'unexpected path' }, 500);
    },
  });
  await assert.rejects(client.submitDeploy('Nil'), (error) => {
    assert.equal(error.code, 'http');
    assert.equal(error.maybeSubmitted, undefined);
    return true;
  });
});

// No URL in the following fixtures is fetched by a real transport. Both
// clients receive the same strict signing identity gate before funding or POST.
const TESTNET_GENESIS = 'b8ff68fc33437e42528a340d8e69b13ccc4fc6be25b6bb8848362d7e77e38919';
const TESTNET_STATUS = {
  networkId: 'testnet-b8ff68fc33437e42', shardId: '/testnet',
  latestBlockNumber: 1464, devMode: true, proposeOnDeploy: true,
};
const OTHER_GENESIS = '07'.repeat(32);
function makeSigningClient(kind, url, fetchImpl, faucet = false) {
  const opts = {url, fetchImpl, faucet, logger:{info(){},warn(){}}};
  return kind === 'server'
    ? new RholoClient({...opts, deployerKey:deployerFromPrivateKey(DEVNET_KEY), needsFaucet:faucet})
    : new web.RholoWebClient({...opts, deployer:{privateKeyHex:DEVNET_KEY}});
}
function fixtureResponse(body, status=200) {return new Response(JSON.stringify(body), {status});}

for (const kind of ['server','browser']) {
  test(`${kind}: public Testnet signing verifies exact pinned D-1 identity before POST`, async () => {
    let deployed = 0;
    const client=makeSigningClient(kind,'https://testnet.rhobot.net',async(url,init)=>{
      assert.equal(init.redirect,'error');
      assert.equal(init.cache,'no-store');
      switch(new URL(url).pathname) {
        case '/api/v1/status':return fixtureResponse(TESTNET_STATUS);
        case '/api/v1/shards':return fixtureResponse(topologyFor('/testnet',TESTNET_GENESIS));
        case '/api/blocks/0/0':return fixtureResponse(zeroFor('/testnet',TESTNET_GENESIS));
        case '/api/v1/deploy':{
          deployed++;
          const body=JSON.parse(init.body);
          assert.ok(verifies(deploySigningPreimage(body.data,TESTNET_GENESIS),{sig:body.signature,deployer:body.deployer}));
          assert.ok(!verifies(deploySigningPreimage(body.data,null),{sig:body.signature,deployer:body.deployer}));
          assert.ok(!verifies(deploySigningPreimage(body.data,OTHER_GENESIS),{sig:body.signature,deployer:body.deployer}));
          return fixtureResponse(`Success!\nDeployId is: ${body.signature}`);
        }
        default:throw new Error('Unexpected fixture request');
      }
    });
    const result=await client.submitDeploy('Nil');
    assert.equal(deployed,1);
    assert.match(result.deployId,/^[0-9a-f]{100,}$/);
  });
  test(`${kind}: public mismatches and missing topology refuse before faucet or deploy`, async () => {
    for(const scenario of ['missing','different','zero-mismatch','wrong-network','ambiguous','topology-failure','both-wrong']){
      let posts=0;
      const client=makeSigningClient(kind,'https://testnet.rhobot.net',async(url,init)=>{
        if(init.method==='POST'){posts++;throw new Error('unexpected write');}
        switch(new URL(url).pathname){
          case '/api/v1/status':return fixtureResponse({...TESTNET_STATUS,networkId:scenario==='wrong-network'?'other':TESTNET_STATUS.networkId});
          case '/api/v1/shards':{
            if(scenario==='topology-failure')return fixtureResponse('unavailable',503);
            const topology=topologyFor('/testnet',scenario==='missing'?undefined:['different','both-wrong'].includes(scenario)?OTHER_GENESIS:TESTNET_GENESIS);
            if(scenario==='ambiguous')topology.shards.push(topology.shards[0]);
            return fixtureResponse(topology);
          }
          case '/api/blocks/0/0':return fixtureResponse(zeroFor('/testnet',['zero-mismatch','both-wrong'].includes(scenario)?OTHER_GENESIS:TESTNET_GENESIS));
          default:throw new Error('unexpected request');
        }
      },true);
      await assert.rejects(client.submitDeploy('Nil'),error=>error.code==='chain-identity',scenario);
      assert.equal(posts,0,scenario);
    }
  });
  test(`${kind}: same URL and shard reset invalidates cached advisory identity before write`, async () => {
    let genesis=TESTNET_GENESIS;
    let posts=0;
    const client=makeSigningClient(kind,'https://testnet.rhobot.net',async(url,init)=>{
      if(init.method==='POST'){posts++;throw new Error('unexpected write');}
      switch(new URL(url).pathname){
        case '/api/v1/status':return fixtureResponse(TESTNET_STATUS);
        case '/api/v1/shards':return fixtureResponse(topologyFor('/testnet',genesis));
        case '/api/blocks/0/0':return fixtureResponse(zeroFor('/testnet',genesis));
        default:throw new Error('unexpected request');
      }
    },true);
    assert.equal((await client.network()).genesisHash,TESTNET_GENESIS);
    genesis=OTHER_GENESIS;
    await assert.rejects(client.submitDeploy('Nil'),error=>error.code==='chain-identity');
    assert.equal(posts,0);
  });
  test(`${kind}: custom chain change after mocked automatic funding refuses signed POST`, async () => {
    let genesis=PLAYGROUND_GENESIS;
    let faucetPosts=0, deployPosts=0;
    const faucetId='cd'.repeat(70);
    const client=makeSigningClient(kind,'https://custom.invalid',async(url,init)=>{
      switch(new URL(url).pathname){
        case '/api/v1/status': return fixtureResponse({networkId:'custom',shardId:'/root',latestBlockNumber:50});
        case '/api/v1/shards': return fixtureResponse(topologyFor('/root',genesis));
        case '/api/blocks/0/0': return fixtureResponse(zeroFor('/root',genesis));
        case '/api/v1/faucet':
          faucetPosts++;genesis=OTHER_GENESIS;
          return fixtureResponse({deployId:faucetId,status:'pending'});
        case `/api/v1/deploy-status/${faucetId}`:
          return fixtureResponse({ProcessedWithSuccess:{deployResult:[],block:{}}});
        case '/api/v1/deploy':deployPosts++;throw new Error('unexpected write');
        default:throw new Error('unexpected request');
      }
    },true);
    await assert.rejects(client.submitDeploy('Nil'),error=>error.code==='chain-identity');
    assert.equal(faucetPosts,1);
    assert.equal(deployPosts,0);
  });
  test(`${kind}: approved D-1 Playground works without the old raw protobuf fallback`,async()=>{
    let sent=false;
    const client=makeSigningClient(kind,'https://playground.rhobot.net',async(url,init)=>{
      switch(new URL(url).pathname){
        case '/api/v1/status':return fixtureResponse({networkId:'playground',shardId:'/playground',latestBlockNumber:700});
        case '/api/v1/shards':return fixtureResponse(topologyFor('/playground',PLAYGROUND_GENESIS));
        case '/api/blocks/0/0':return fixtureResponse(zeroFor('/playground',PLAYGROUND_GENESIS));
        case '/api/v1/deploy':{
          const body=JSON.parse(init.body);sent=true;
          assert.ok(verifies(deploySigningPreimage(body.data,PLAYGROUND_GENESIS),{sig:body.signature,deployer:body.deployer}));
          return fixtureResponse(`Success!\nDeployId is: ${body.signature}`);
        }
        default:throw new Error('unexpected request');
      }
    });
    await client.submitDeploy('Nil');
    assert.ok(sent);
  });
}
