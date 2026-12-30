import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Feed, checkBridge, discoverGoggles } from '../feed.mjs';

const info = Buffer.from('0000001c494e464f000000050000002a000005a00000032a0000003c00000001','hex');
function frame(sequence, video) {
  const b = Buffer.alloc(20);
  b.writeUInt32BE(16 + video.length); b.write('FRAM', 4); b.writeUInt32BE(sequence, 16);
  return Buffer.concat([b, Buffer.from(video)]);
}
const sps = [0,0,1,0x67,0x64,0,0x29,3];
const pps = [0,0,1,0x68,4];
const idr = [0,0,1,0x65,7,9];
const delta = [0,0,1,0x61,0xac];
const turn = () => new Promise(resolve => setImmediate(resolve));

test('bridge requests are authenticated with a volatile header and bypass browser cache', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('{}'));
  await checkBridge('temp-token');
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url, 'http://127.0.0.1:47802/v1/health');
  assert.equal(options.headers.Authorization, 'Bearer temp-token');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.credentials, 'omit');
  assert.equal(options.redirect, 'error');
});

test('feed waits for keyed H.264, adds cached parameter sets, and resyncs on discontinuities', async t => {
  const decoders = [];
  class Decoder {
    constructor(callbacks) { this.callbacks = callbacks; this.chunks = []; decoders.push(this); }
    configure(config) { this.config = config; this.state = 'configured'; }
    decode(chunk) { this.chunks.push(chunk); }
    close() { this.state = 'closed'; }
  }
  t.mock.method(globalThis, 'fetch', async () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(Buffer.concat([
        info, frame(1, [...sps, ...pps]), frame(2, delta), frame(3, idr),
        frame(4, delta), frame(6, delta), frame(7, idr)
      ]));
    }
  }), { headers: { 'X-Cast-Nonce': '42' } }));
  globalThis.VideoDecoder = Decoder;
  globalThis.EncodedVideoChunk = class { constructor(value) { Object.assign(this, value); } };
  const rendered = [];
  const feed = new Feed('192.168.4.1', () => {}, (_, video) => rendered.push(video));
  t.after(() => { feed.stop(); delete globalThis.VideoDecoder; delete globalThis.EncodedVideoChunk; });
  feed.connect('one-time-token');
  await turn();
  assert.equal(decoders.length, 2);
  assert.equal(decoders[0].state, 'closed');
  assert.equal(decoders[1].config.codec, 'avc1.640029');
  assert.deepEqual(decoders[0].chunks.map(x => x.type), ['key', 'delta']);
  assert.deepEqual(decoders[1].chunks.map(x => x.type), ['key']);
  assert.deepEqual([...decoders[1].chunks[0].data], [0,0,0,1,0x67,0x64,0,0x29,3,0,0,0,1,0x68,4,0,0,0,1,0x65,7,9]);
  let closed = 0;
  const output = { close: () => { closed++; } };
  decoders[0].callbacks.output(output);
  decoders[1].callbacks.output(output);
  assert.equal(rendered.length, 1);
  assert.equal(closed, 2);
  assert.match(feed.status, /1440 × 810/);
  feed.stop();
  assert.equal(decoders[1].state, 'closed');
});

test('bridge authorization failures never display the raw response', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('Do not render this response', { status: 401 }));
  await assert.rejects(checkBridge('old-token'), /^Error: Bridge token rejected/);
});

test('discovery uses bearer authorization and filters malformed or public addresses', async () => {
 const original=globalThis.fetch;
 try {
  globalThis.fetch=async (url,options)=>{
   assert.equal(url,'http://127.0.0.1:47802/v1/discover');
   assert.equal(options.headers.Authorization,'Bearer test-token');
   assert.equal(options.cache,'no-store');
   return new Response(JSON.stringify([
    {hostname:'goggles.local',address:'192.168.4.20',id:'abcdef'},
    {hostname:'goggles.local',address:'192.168.4.21',id:'fedcba'},
    {hostname:'goggles.local',address:'8.8.8.8',id:'abcdef'},
    {hostname:'goggles.local',address:'127.0.0.1',id:'abcdef'},
    {hostname:'bad.local/path',address:'192.168.4.20',id:'abcdef'},
    {hostname:'goggles.local',address:'192.168.4.20',id:'wrong'},
    {hostname:'goggles.local',address:'192.168.4.22',id:123456},
    {hostname:'goggles.local',address:'192.168.4.23',id:{toString:null}}
   ]));
  };
  assert.deepEqual((await discoverGoggles('test-token')).map(x=>x.address),['192.168.4.20','192.168.4.21']);
 } finally {globalThis.fetch=original;}
});

test('discovery reports scan-specific bridge errors without confusing them with stream errors', async t => {
  for (const [status, message] of [[401,/Bridge token rejected/], [403,/Bridge denied access/i], [404,/updated local bridge/], [429,/Another discovery is already running/], [502,/Discovery is unavailable/]]) {
    const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('Do not render this response', { status }));
    await assert.rejects(discoverGoggles('test-token'), message);
    fetch.mock.restore();
  }
});

test('stream HTTP 429 continues to report the stream limit', async t => {
  t.mock.method(globalThis, 'fetch', async (url) => {
    assert.match(url, /\/v1\/stream\?/);
    return new Response('Do not render this response', { status: 429 });
  });
  globalThis.VideoDecoder = class {};
  globalThis.EncodedVideoChunk = class {};
  const feed = new Feed('192.168.4.20', () => {}, () => {});
  t.after(() => { feed.stop(); delete globalThis.VideoDecoder; delete globalThis.EncodedVideoChunk; });
  feed.connect('test-token');
  await turn();
  assert.match(feed.status, /stream limit/);
  assert.equal(feed.run, null);
});
