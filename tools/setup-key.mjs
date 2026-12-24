// Runs in GitHub Actions only. Makes the owner's key pair; the private half is locked with SITE_PASSWORD.
import { webcrypto as c, randomBytes } from 'node:crypto'; import fs from 'node:fs';
const raw = (process.env.SITE_PASSWORD || '').normalize('NFC'); const pw = raw.trim();
if (raw !== pw) console.log('Note: spaces or a new line at the start or end of the password were removed.');
if (pw.length < 12) { console.error('Add a repository secret named SITE_PASSWORD (12+ characters) first.'); process.exit(1); }
const kp = await c.subtle.generateKey({name:'ECDH', namedCurve:'P-256'}, true, ['deriveBits']);
const pub = Buffer.from(await c.subtle.exportKey('spki', kp.publicKey));
const priv = new Uint8Array(await c.subtle.exportKey('pkcs8', kp.privateKey));
const salt = randomBytes(16), iv = randomBytes(12), iter = 600000;
const base = await c.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
const w = await c.subtle.deriveKey({name:'PBKDF2', salt, iterations: iter, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['encrypt']);
const encPriv = Buffer.from(await c.subtle.encrypt({name:'AES-GCM', iv}, w, priv));
const b = u => Buffer.from(u).toString('base64');
fs.mkdirSync('keys', {recursive: true});
fs.writeFileSync('keys/owner.json', JSON.stringify({pub: b(pub), encPriv: b(encPriv), salt: b(salt), iv: b(iv), iter}, null, 1));
console.log('keys/owner.json written');
