// AES-128-GCM candidate collector for Android WeChat 8.0.79 (3183), arm64.
// Loaded by capture_wechat4_key.py; candidates are sent as binary messages.
'use strict';
const aff = Process.findModuleByName('libaff_biz.so');
if (!aff || Process.arch !== 'arm64') throw new Error('Unsupported process or architecture');
// Verify the PLT instruction bytes before using this build-specific GOT layout.
const expected = [0x10, 0x20, 0x00, 0xd0, 0x11, 0x2e, 0x46, 0xf9, 0x10, 0x62, 0x31, 0x91, 0x20, 0x02, 0x1f, 0xd6];
const actual = new Uint8Array(aff.base.add(0x25786f0).readByteArray(expected.length));
if (!expected.every((v, i) => actual[i] === v)) throw new Error('Unsupported libaff_biz.so build');
function binding(offset) {
  const address = aff.base.add(offset).readPointer();
  const owner = Process.findModuleByAddress(address);
  if (!owner || owner.name !== 'libcrypto.so' || !owner.path.includes('/com.tencent.mm-')) {
    throw new Error('Unexpected crypto binding at GOT offset 0x' + offset.toString(16));
  }
  return address;
}
const cipher128 = new NativeFunction(binding(0x297bd10), 'pointer', [])();
const contexts = new Map();
const seen = new Set();
for (const [kind, offset] of [['encrypt', 0x297ac58], ['decrypt', 0x297ac78]]) {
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
send({event: 'ready'});
