// AES-128-GCM candidate collector for Android WeChat (arm64).
// Loaded by wc4_backup_decrypt.key (wc4-backup key); candidates are sent as binary messages.
'use strict';
// Build-specific layout, keyed by WeChat version. A build is recognised by matching the 16
// bytes of one PLT stub; GOT slots are image-relative offsets read after the check passes.
const BUILDS = [
  {
    version: '8.0.79 (3183)', sha256: '6cbe9c6f29c0a1ccf9075dd7824d495c5b7fbc02cf90b796718a89fad051260b',
    plt: 0x25786f0,
    pltBytes: [0x10, 0x20, 0x00, 0xd0, 0x11, 0x2e, 0x46, 0xf9, 0x10, 0x62, 0x31, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x297bd10, encrypt: 0x297ac58, decrypt: 0x297ac78 },
  },
  {
    version: '8.0.81 (3220)', sha256: '0d52011e17e606bac830a10dc660d12d9fba34a11f176c50d7fe0ae9981097f9',
    plt: 0x27376f0,
    pltBytes: [0x70, 0x21, 0x00, 0xf0, 0x11, 0x66, 0x47, 0xf9, 0x10, 0x22, 0x3b, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x2b66ec8, encrypt: 0x2b65dc0, decrypt: 0x2b65de0 },
  },
  {
    // Same release but loaded through Tinker hot-patch patch-3aeb5517
    // (/data/data/com.tencent.mm/tinker/*/lib/lib/arm64-v8a/libaff_biz.so).
    version: '8.0.81 (3220, tinker 3aeb5517)', sha256: '7020a5da2b515ce440636e0cc35cd367b56c6e6e0aa00ee87e1aa52f633e0387',
    plt: 0x2759d20,
    pltBytes: [0x90, 0x21, 0x00, 0xb0, 0x11, 0xa2, 0x40, 0xf9, 0x10, 0x02, 0x05, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x2b8a140, encrypt: 0x2b89038, decrypt: 0x2b89058 },
  },
  {
    version: "tinker 5065f051", sha256: '2bd319a8cb140db2ac3cbfe5dc498a82bc50f6328e7abdee70c0c2c98ebc7339',
    // PLT stubs: aes@0x27631d0 enc@0x2760fc0 dec@0x2761000
    plt: 0x27631d0,
    pltBytes: [0x90, 0x21, 0x00, 0xf0, 0x11, 0x9a, 0x47, 0xf9, 0x10, 0xc2, 0x3c, 0x91, 0x20, 0x02, 0x1f, 0xd6],
    got: { cipher128: 0x2b96f30, encrypt: 0x2b95e28, decrypt: 0x2b95e48 },
  },
];
const aff = Process.findModuleByName('libaff_biz.so');
if (!aff || Process.arch !== 'arm64') throw new Error('Unsupported process or architecture');
let build = null;
for (const candidate of BUILDS) {
  const actual = new Uint8Array(aff.base.add(candidate.plt).readByteArray(candidate.pltBytes.length));
  if (candidate.pltBytes.every((v, i) => actual[i] === v)) { build = candidate; break; }
}
if (!build) throw new Error('Unsupported libaff_biz.so build; known: ' + BUILDS.map(b => b.version).join(', '));
function binding(offset) {
  const address = aff.base.add(offset).readPointer();
  const owner = Process.findModuleByAddress(address);
  if (!owner || owner.name !== 'libcrypto.so' || !owner.path.includes('/com.tencent.mm-')) {
    throw new Error('Unexpected crypto binding at GOT offset 0x' + offset.toString(16));
  }
  return address;
}
const cipher128 = new NativeFunction(binding(build.got.cipher128), 'pointer', [])();
const contexts = new Map();
const seen = new Set();
for (const [kind, offset] of [['encrypt', build.got.encrypt], ['decrypt', build.got.decrypt]]) {
  Interceptor.attach(binding(offset), { onEnter(args) {
    try {
      const ctx = args[0].toString();
      if (!args[1].isNull()) {
        if (args[1].equals(cipher128)) contexts.set(ctx, true);
        else contexts.delete(ctx);
      }
      if (!contexts.has(ctx) || args[3].isNull()) return;
      const bytes = args[3].readByteArray(16);
      const id = Array.from(new Uint8Array(bytes)).map(v => v.toString(16).padStart(2, '0')).join('');
      if (seen.has(id)) return;
      seen.add(id);
      const lr = this.context.lr;
      const owner = Process.findModuleByAddress(lr);
      send({event: 'candidate', kind, caller: owner ? owner.name + '+0x' + lr.sub(owner.base).toString(16) : 'unknown'}, bytes);
    } catch (e) { send({event: 'read_error', detail: String(e)}); }
  }});
}
send({event: 'ready', build: build.version});
