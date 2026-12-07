// Dedicated WASI worker. Permit randomness only, no filesystem or stdout.
const expected = 'aae67cd17ce5ccb327b42962354c7ecee163f6a54eae1bc735b0417c85395909';
async function boot() {
  const chat = self.location.pathname === '/javascripts/dm-chat-worker.js';
  const integrity = chat ? '6f3cf47f60c248472dc0a30ae9f73daf5d5ee87af6e34b0ea67ee26c2b101179' : expected;
  const bytes = await (
    await fetch((chat ? '/javascripts/dm-chat.wasm?v=' : '/javascripts/dm-core.wasm?v=') + integrity, { redirect: 'error', credentials: 'omit' })
  ).arrayBuffer();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  if (Array.from(digest, (n) => n.toString(16).padStart(2, '0')).join('') !== integrity) throw Error();
  let core;
  const { instance } = await WebAssembly.instantiate(bytes, {
    wasi_snapshot_preview1: {
      clock_time_get(id, precision, out) {
        if (id !== 0 && id !== 1) return 28;
        const ns = id === 0 ? BigInt(Date.now()) * 1000000n : BigInt(Math.floor(performance.now() * 1000000));
        new DataView(core.memory.buffer).setBigUint64(out, ns, true);
        return 0;
      },
      random_get(ptr, len) {
        for (let i = 0; i < len; i += 65536)
          crypto.getRandomValues(new Uint8Array(core.memory.buffer, ptr + i, Math.min(65536, len - i)));
        return 0;
      },
      environ_sizes_get(count, size) {
        const view = new DataView(core.memory.buffer);
        view.setUint32(count, 0, true);
        view.setUint32(size, 0, true);
        return 0;
      },
      environ_get: () => 0,
      fd_write: () => 8,
      proc_exit: () => {
        throw Error();
      },
    },
  });
  core = instance.exports;
  return core;
}
const allowRawTestMLS = false;
let ready;
async function invoke(data) {
  const core = await (ready ??= boot());
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  const ptr = core.es_dm_alloc(bytes.length);
  if (!ptr) throw Error();
  new Uint8Array(core.memory.buffer, ptr, bytes.length).set(bytes);
  bytes.fill(0);
  const result = core.es_dm_call(ptr);
  core.es_dm_free(ptr);
  const view = new Uint8Array(core.memory.buffer, result);
  const value = JSON.parse(new TextDecoder().decode(view.subarray(0, view.indexOf(0))));
  core.es_dm_free(result);
  return value;
}
const ops = new Set(['mlsNew', 'mlsOffer', 'mlsStart', 'mlsJoin', 'mlsUpdate', 'mlsAccept', 'mlsSend', 'mlsRead']);
async function transact(data) {
  if (!self.dmDeviceStore) importScripts('/javascripts/dm-device-store.js');
  const db = self.dmDeviceStore,
    me = data.me;
  if (data.op === 'devicePending') return { pending: await db.pending(me) };
  if (data.op === 'deviceAck') return { acked: await db.ack(me, data.generation, data.bytes) };
  const q = data.request;
  if (!q || !ops.has(q.op) || ['state', 'secret', 'key', 'me'].some((k) => Object.hasOwn(q, k)))
    throw Error();
  const prior = await db.read(me),
    generation = prior?.generation ?? 0;
  if (data.generation !== generation || (q.op === 'mlsNew') !== !prior) throw Error();
  const result = await invoke({ ...q, me, state: prior?.state });
  if (!result.state || result.state.generation !== generation + 1) throw Error();
  const { state, ...visible } = result;
  // Only MLS library output and public routing metadata may enter the outbox.
  // Never include the request, plaintext, checkpoint or local wrapping key.
  let wire = null;
  if (q.op === 'mlsSend')
    wire = {
      thread: q.thread,
      event: { id: q.event.id, target: q.event.target, sender: q.event.sender, action: q.event.action },
      packet: visible.packet,
    };
  if (q.op === 'mlsNew') wire = { descriptor: visible.descriptor, package: visible.package };
  if (q.op === 'mlsStart') wire = { thread: q.thread, welcome: visible.welcome };
  if (q.op === 'mlsUpdate') wire = { thread: q.thread, commit: visible.commit, welcome: visible.welcome };
  const bytes = wire && new TextEncoder().encode(JSON.stringify(wire));
  await db.commit(me, generation, state, bytes);
  return { ...visible, generation: generation + 1 };
}
self.onmessage = async ({ data, ports }) => {
  try {
    if (!allowRawTestMLS && data?.op?.startsWith('mls'))
      throw Error('Use the transactional device interface');
    const value = ['deviceMLS', 'deviceAck', 'devicePending'].includes(data.op)
      ? await transact(data)
      : await invoke(data);
    ports[0].postMessage(value);
  } catch {
    ready = null;
    ports[0].postMessage({ error: true });
  } finally {
    ports[0].close();
  }
};
