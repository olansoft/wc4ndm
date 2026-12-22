// Experimental (key_id, key) probe for Android WeChat (arm64).
// Parameters are passed via `globalThis.__PROBE_CONFIG__` (optional):
//   { mode: 'after-call' | 'evp' | 'roam-onleave', includeEvp: boolean }
'use strict';

const CONFIG = globalThis.__PROBE_CONFIG__ || { mode: 'after-call', includeEvp: true };

const BUILDS = [
  {
    version: '8.0.81 (3220, tinker 3aeb5517)',
    sha256: '7020a5da2b515ce440636e0cc35cd367b56c6e6e0aa00ee87e1aa52f633e0387',
    plt: 0x2759d20,
    pltBytes: [0x90, 0x21, 0x00, 0xb0, 0x11, 0xa2, 0x40, 0xf9, 0x10, 0x02, 0x05, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x2b8a140, encrypt: 0x2b89038, decrypt: 0x2b89058 },
    roam: { getEncKey: 0x1c48bb0, insertKey: 0x1c49358, getDecKey: 0x1c493d4 },
    afterCall: null,
  },
  {
    version: 'tinker 5065f051',
    sha256: '2bd319a8cb140db2ac3cbfe5dc498a82bc50f6328e7abdee70c0c2c98ebc7339',
    plt: 0x27631d0,
    pltBytes: [0x90, 0x21, 0x00, 0xf0, 0x11, 0x9a, 0x47, 0xf9, 0x10, 0xc2, 0x3c, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x2b96f30, encrypt: 0x2b95e28, decrypt: 0x2b95e48 },
    roam: { getEncKey: 0x1c5133c, insertKey: 0x1c51ae4, getDecKey: 0x1c51b60 },
    // Single-point onEnter hooks right after GetDecKey / GetEncKey return (avoids onLeave trampolines).
    afterCall: { afterGetDecKey: 0x1c3fe68, afterGetEncKey: 0x1c3d5ac },
  },
];

const aff = Process.findModuleByName('libaff_biz.so');
if (!aff || Process.arch !== 'arm64') {
  throw new Error('Unsupported process or architecture');
}
const affEnd = aff.base.add(aff.size);

let build = null;
for (const candidate of BUILDS) {
  const actual = new Uint8Array(aff.base.add(candidate.plt).readByteArray(candidate.pltBytes.length));
  if (candidate.pltBytes.every((v, i) => actual[i] === v)) {
    build = candidate;
    break;
  }
}
if (!build) {
  throw new Error('Unsupported libaff_biz.so build; known: ' + BUILDS.map(b => b.version).join(', '));
}

function binding(offset) {
  const address = aff.base.add(offset).readPointer();
  const owner = Process.findModuleByAddress(address);
  if (!owner || owner.name !== 'libcrypto.so' || !owner.path.includes('/com.tencent.mm-')) {
    throw new Error('Unexpected crypto binding at GOT offset 0x' + offset.toString(16));
  }
  return address;
}

function bytesToHex(buf) {
  if (!buf) return '';
  return Array.from(new Uint8Array(buf)).map(v => v.toString(16).padStart(2, '0')).join('');
}

function readLibcxxString(ptr) {
  if (ptr.isNull()) return null;
  const structBuf = ptr.readByteArray(24);
  const b0 = ptr.readU8();
  let len, dataPtr;
  if ((b0 & 1) === 0) {
    len = b0 >>> 1;
    dataPtr = ptr.add(1);
  } else {
    len = ptr.add(8).readU64().toNumber();
    dataPtr = ptr.add(16).readPointer();
  }
  if (len === 0) return { len: 0, bytes: null, structHex: bytesToHex(structBuf) };
  if (len < 0 || len > 128 || dataPtr.isNull()) {
    return { len, invalid: true, structHex: bytesToHex(structBuf) };
  }
  return { len, bytes: dataPtr.readByteArray(len), structHex: bytesToHex(structBuf) };
}

function fastCaller(lr) {
  if (lr.compare(aff.base) >= 0 && lr.compare(affEnd) < 0) {
    return 'libaff_biz.so+0x' + lr.sub(aff.base).toString(16);
  }
  return lr.toString();
}

const seenRoam = new Set();
function emitRoamKey(source, keyId, result, caller) {
  if (!result || result.invalid) {
    send({
      event: 'read_error',
      source,
      key_id: keyId,
      struct_hex: result ? result.structHex : null,
      detail: result ? 'invalid string len ' + result.len : 'null string ptr',
    });
    return;
  }
  if (result.len === 0 || !result.bytes) {
    send({ event: 'key_empty', source, key_id: keyId, caller });
    return;
  }
  const dedup = source + '|' + keyId + '|' + bytesToHex(result.bytes);
  if (seenRoam.has(dedup)) return;
  seenRoam.add(dedup);
  const payload = { event: 'roam_key', source, key_id: keyId, key_len: result.len, caller };
  if (result.len !== 16 && result.len !== 24 && result.len !== 32) {
    payload.struct_hex = result.structHex;
  }
  send(payload, result.bytes);
}

const activeMode = CONFIG.mode || 'after-call';

if (activeMode === 'after-call') {
  if (!build.afterCall) {
    throw new Error('after-call offsets not defined for build: ' + build.version);
  }
  // Right after `bl GetDecKey` at 0x1c3fe64: x19+0x28 is key_id, sp+0x28 is std::string key.
  Interceptor.attach(aff.base.add(build.afterCall.afterGetDecKey), {
    onEnter() {
      try {
        const keyId = this.context.x19.add(0x28).readU64().toString();
        const result = readLibcxxString(this.context.sp.add(0x28));
        emitRoamKey('afterGetDecKey', keyId, result, 'libaff_biz.so+0x' + build.afterCall.afterGetDecKey.toString(16));
      } catch (e) {
        send({ event: 'read_error', source: 'afterGetDecKey', detail: String(e) });
      }
    },
  });
  // Right after `bl GetEncKey` at 0x1c3d5a8: sp+0x0 is key_id, sp+0x8 is std::string key.
  Interceptor.attach(aff.base.add(build.afterCall.afterGetEncKey), {
    onEnter() {
      try {
        const keyId = this.context.sp.readU64().toString();
        const result = readLibcxxString(this.context.sp.add(0x8));
        emitRoamKey('afterGetEncKey', keyId, result, 'libaff_biz.so+0x' + build.afterCall.afterGetEncKey.toString(16));
      } catch (e) {
        send({ event: 'read_error', source: 'afterGetEncKey', detail: String(e) });
      }
    },
  });
  // insert_key(map*, const uint64* key_id, const string* key) — entry-only hook.
  Interceptor.attach(aff.base.add(build.roam.insertKey), {
    onEnter(args) {
      try {
        if (args[1].isNull() || args[2].isNull()) return;
        const keyId = args[1].readU64().toString();
        const result = readLibcxxString(args[2]);
        emitRoamKey('insertKey', keyId, result, fastCaller(this.context.lr));
      } catch (e) {
        send({ event: 'read_error', source: 'insertKey', detail: String(e) });
      }
    },
  });
} else if (activeMode === 'roam-onleave') {
  Interceptor.attach(aff.base.add(build.roam.getEncKey), {
    onEnter(args) {
      this.out = args[0];
      this.caller = fastCaller(this.context.lr);
    },
    onLeave() {
      try {
        if (!this.out || this.out.isNull()) return;
        const keyId = this.out.readU64().toString();
        const result = readLibcxxString(this.out.add(8));
        emitRoamKey('GetEncKey', keyId, result, this.caller);
      } catch (e) {
        send({ event: 'read_error', source: 'GetEncKey', detail: String(e) });
      }
    },
  });
  Interceptor.attach(aff.base.add(build.roam.insertKey), {
    onEnter(args) {
      try {
        if (args[1].isNull() || args[2].isNull()) return;
        const keyId = args[1].readU64().toString();
        const result = readLibcxxString(args[2]);
        emitRoamKey('insertKey', keyId, result, fastCaller(this.context.lr));
      } catch (e) {
        send({ event: 'read_error', source: 'insertKey', detail: String(e) });
      }
    },
  });
  Interceptor.attach(aff.base.add(build.roam.getDecKey), {
    onEnter(args) {
      this.out = args[0];
      this.keyId = args[2].toString();
      this.caller = fastCaller(this.context.lr);
    },
    onLeave() {
      try {
        const result = readLibcxxString(this.out);
        emitRoamKey('GetDecKey', this.keyId, result, this.caller);
      } catch (e) {
        send({ event: 'read_error', source: 'GetDecKey', key_id: this.keyId, detail: String(e) });
      }
    },
  });
}

if (activeMode === 'evp' || CONFIG.includeEvp) {
  const cipher128 = new NativeFunction(binding(build.got.cipher128), 'pointer', [])();
  const contexts = new Map();
  const seenEvp = new Set();
  for (const [kind, offset] of [['encrypt', build.got.encrypt], ['decrypt', build.got.decrypt]]) {
    Interceptor.attach(binding(offset), {
      onEnter(args) {
        try {
          const ctx = args[0].toString();
          if (!args[1].isNull()) {
            if (args[1].equals(cipher128)) contexts.set(ctx, true);
            else contexts.delete(ctx);
          }
          if (!contexts.has(ctx) || args[3].isNull()) return;
          const bytes = args[3].readByteArray(16);
          const keyHex = bytesToHex(bytes);
          const caller = fastCaller(this.context.lr);
          const dedup = kind + '|' + keyHex + '|' + caller;
          if (seenEvp.has(dedup)) return;
          seenEvp.add(dedup);
          const ivHex = !args[2].isNull() ? bytesToHex(args[2].readByteArray(12)) : null;
          send({ event: 'evp_key', kind, key_len: 16, caller, iv_hex: ivHex }, bytes);
        } catch (e) {
          send({ event: 'read_error', source: 'EVP_' + kind, detail: String(e) });
        }
      },
    });
  }
}

send({
  event: 'ready',
  build: build.version,
  mode: activeMode,
  include_evp: activeMode === 'evp' || Boolean(CONFIG.includeEvp),
  aff_path: aff.path,
  aff_base: aff.base.toString(),
});
