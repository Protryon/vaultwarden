// registers an account like a client from before v2 encryption
import crypto from 'crypto';
const b64 = (b) => Buffer.from(b).toString('base64');
const enc = (data, k) => {
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', k.subarray(0, 32), iv);
  const ct = Buffer.concat([c.update(data), c.final()]);
  const mac = crypto.createHmac('sha256', k.subarray(32)).update(iv).update(ct).digest();
  return `2.${b64(iv)}|${b64(ct)}|${b64(mac)}`;
};
export async function registerV1(email, pw) {
  const mk = crypto.pbkdf2Sync(pw, email, 600000, 32, 'sha256'),
    hash = b64(crypto.pbkdf2Sync(mk, pw, 1, 32, 'sha256'));
  const ex = (i) =>
    crypto
      .createHmac('sha256', mk)
      .update(i)
      .update(Buffer.from([1]))
      .digest();
  const sk = Buffer.concat([ex('enc'), ex('mac')]);
  const uk = crypto.randomBytes(64);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const r = await fetch(process.env.E2E_PLAIN_URL + '/identity/accounts/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      email,
      name: 'T',
      masterPasswordHash: hash,
      key: enc(uk, sk),
      kdf: 0,
      kdfIterations: 600000,
      keys: { publicKey: b64(publicKey), encryptedPrivateKey: enc(privateKey, uk) },
    }),
  });
  if (!r.ok) throw Error('v1 register ' + r.status + (await r.text()));
}
