const enc = new TextEncoder();
const dec = new TextDecoder();

const VERSION = 1;
const REQ_KEY_INFO = enc.encode("vex-enc-v1/req-key");
const RES_KEY_INFO = enc.encode("vex-enc-v1/res-key");
const REQ_AAD_PREFIX = enc.encode("vex-enc-v1/req");
const RES_AAD_PREFIX = enc.encode("vex-enc-v1/res");

function concat(...parts) {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function toBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(bytes) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export async function computeFingerprint(publicKeyBytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", publicKeyBytes));
  return `sha256:${toHex(digest)}`;
}

export async function verifyNode(
  baseUrl,
  expectedFingerprint = null,
  { token = null, fetchImpl = fetch } = {}
) {
  const origin = baseUrl.replace(/\/+$/, "");
  const res = await fetchImpl(`${origin}/identity`, { cache: "no-store" });
  if (!res.ok) throw new Error(`GET /identity failed with HTTP ${res.status}`);
  const id = await res.json();
  if (id.version !== VERSION || typeof id.publicKey !== "string") {
    throw new Error("Unsupported node identity format");
  }

  const publicKeyBytes = fromBase64Url(id.publicKey);
  if (publicKeyBytes.length !== 65 || publicKeyBytes[0] !== 0x04) {
    throw new Error("Node returned invalid P-256 public key");
  }
  const fingerprint = await computeFingerprint(publicKeyBytes);
  if (id.fingerprint && id.fingerprint !== fingerprint) {
    throw new Error("Node identity fingerprint mismatch");
  }
  if (expectedFingerprint && fingerprint !== expectedFingerprint.trim().toLowerCase()) {
    throw new Error(
      `Pinned node key mismatch: expected ${expectedFingerprint}, got ${fingerprint}`
    );
  }

  const client = await createEncryptedClient(origin, {
    publicKeyBytes,
    fingerprint,
    token,
    fetchImpl,
  });
  const health = await client.json("/health");
  if (!health.ok || health.body?.ok !== true) {
    throw new Error("Node failed encrypted health verification");
  }
  return { fingerprint, publicKey: id.publicKey, health: health.body, client };
}

export async function createEncryptedClient(
  baseUrl,
  { fingerprint = null, publicKeyBytes = null, token = null, fetchImpl = fetch } = {}
) {
  const origin = baseUrl.replace(/\/+$/, "");
  if (!publicKeyBytes) {
    const res = await fetchImpl(`${origin}/identity`, { cache: "no-store" });
    if (!res.ok) throw new Error(`GET /identity failed with HTTP ${res.status}`);
    const id = await res.json();
    publicKeyBytes = fromBase64Url(id.publicKey);
    const actual = await computeFingerprint(publicKeyBytes);
    if (fingerprint && actual !== fingerprint.trim().toLowerCase()) {
      throw new Error(`Pinned node key mismatch: expected ${fingerprint}, got ${actual}`);
    }
    fingerprint = actual;
  } else if (!fingerprint) {
    fingerprint = await computeFingerprint(publicKeyBytes);
  }

  const serverKey = await crypto.subtle.importKey(
    "raw",
    publicKeyBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );

  async function request(path, { method = "GET", headers = {}, body = null } = {}) {
    const innerHeaders = { ...headers };
    if (token && !Object.keys(innerHeaders).some((k) => k.toLowerCase() === "x-relay-key")) {
      innerHeaders["x-relay-key"] = token;
    }

    const eph = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"]
    );
    const epk = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const shared = await crypto.subtle.deriveBits(
      { name: "ECDH", public: serverKey },
      eph.privateKey,
      256
    );
    const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const reqKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: concat(REQ_KEY_INFO, epk, publicKeyBytes) },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"]
    );
    const resKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: concat(RES_KEY_INFO, epk, publicKeyBytes) },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    const reqAad = concat(REQ_AAD_PREFIX, epk, publicKeyBytes, salt);
    const resAad = concat(RES_AAD_PREFIX, epk, publicKeyBytes, salt);
    const plainReq = enc.encode(JSON.stringify({ method, path, headers: innerHeaders, body }));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: reqAad }, reqKey, plainReq)
    );

    const outerRes = await fetchImpl(`${origin}/encrypted`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        v: VERSION,
        epk: toBase64Url(epk),
        salt: toBase64Url(salt),
        iv: toBase64Url(iv),
        ct: toBase64Url(ct),
      }),
    });
    if (!outerRes.ok) {
      const errText = await outerRes.text().catch(() => "");
      throw new Error(`Encrypted transport error HTTP ${outerRes.status}: ${errText}`);
    }

    const wire = new Uint8Array(await outerRes.arrayBuffer());
    if (wire.length < 1 + 12 + 16 || wire[0] !== VERSION) {
      throw new Error("Invalid encrypted response framing");
    }
    const resIv = wire.subarray(1, 13);
    const resCt = wire.subarray(13);
    const plainRes = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: resIv, additionalData: resAad },
        resKey,
        resCt
      )
    );
    if (plainRes.length < 4) throw new Error("Truncated decrypted response header");
    const view = new DataView(plainRes.buffer, plainRes.byteOffset, plainRes.byteLength);
    const status = view.getUint16(0, false);
    const ctypeLen = view.getUint16(2, false);
    if (plainRes.length < 4 + ctypeLen) throw new Error("Truncated decrypted content-type");
    const contentType = dec.decode(plainRes.subarray(4, 4 + ctypeLen));
    const resBody = plainRes.subarray(4 + ctypeLen);
    return { ok: status >= 200 && status < 300, status, contentType, bytes: resBody };
  }

  async function json(path, opts = {}) {
    const res = await request(path, opts);
    const text = dec.decode(res.bytes);
    return {
      ok: res.ok,
      status: res.status,
      contentType: res.contentType,
      body: text ? JSON.parse(text) : null,
    };
  }

  return { fingerprint, publicKey: toBase64Url(publicKeyBytes), request, json };
}
