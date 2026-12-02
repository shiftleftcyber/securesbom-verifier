// Smoke test for the WASM build against the committed offline samples.
// Usage: node cmd/securesbom-verifier-wasm/smoke.mjs <wasm-dir> <samples-dir>
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'

const [wasmDir, samplesDir] = process.argv.slice(2)
await import(path.resolve(wasmDir, 'wasm_exec.js'))

const go = new globalThis.Go()
const wasm = fs.readFileSync(path.join(wasmDir, 'securesbom-verifier.wasm'))
const { instance } = await WebAssembly.instantiate(wasm, go.importObject)
go.run(instance)

const sample = (name) => fs.readFileSync(path.join(samplesDir, name), 'utf8')
const verify = (req) => JSON.parse(globalThis.securesbomVerifier.verify(JSON.stringify(req)))
const publicKeyPem = sample('pubkey.pem')

const cdx = sample('sample.cdx.signed.json')
assert.equal(verify({ mode: 'cyclonedx-embedded', sbom: cdx, publicKeyPem }).code, 'valid')

assert.equal(
  verify({ mode: 'aibom-embedded', sbom: sample('sample.aibom.signed.json'), publicKeyPem }).code,
  'valid',
)

assert.equal(
  verify({
    mode: 'spdx-detached',
    sbom: sample('sample.spdx.json'),
    signature: sample('sample.spdx.sig'),
    publicKeyPem,
  }).code,
  'valid',
)

const doc = JSON.parse(cdx)
const signature = JSON.stringify(doc.signature)
delete doc.signature
assert.equal(
  verify({ mode: 'cyclonedx-detached', sbom: JSON.stringify(doc, null, 2), signature, publicKeyPem }).code,
  'valid',
)

doc.components[0].version = '0.0.0-tampered'
assert.equal(
  verify({ mode: 'cyclonedx-detached', sbom: JSON.stringify(doc), signature, publicKeyPem }).code,
  'signature_invalid',
)

console.log(`securesbom-verifier ${globalThis.securesbomVerifier.version}: WASM smoke test passed`)
process.exit(0)
