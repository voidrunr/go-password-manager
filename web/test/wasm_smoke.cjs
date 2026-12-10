const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const goroot = execSync("go env GOROOT").toString().trim();
globalThis.require = require;
globalThis.fs = fs;
globalThis.path = path;
require(path.join(goroot, "lib", "wasm", "wasm_exec.js"));

const go = new Go();
let failures = 0;

function assert(cond, msg) {
  if (!cond) {
    failures++;
    console.error("FAIL:", msg);
  } else {
    console.log("ok:", msg);
  }
}

function call(op, payload) {
  const res = globalThis.gophkeeper.call(op, JSON.stringify(payload));
  if (!res.ok) throw new Error(op + ": " + res.error);
  return JSON.parse(res.result);
}

function parsePHC(phc) {
  const parts = phc.split("$");
  const m = {};
  for (const kv of parts[3].split(",")) {
    const [k, v] = kv.split("=");
    m[k] = parseInt(v, 10);
  }
  const b64 = (s) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  return { memory: m.m, time: m.t, threads: m.p, salt: b64(parts[4]) };
}

function run() {
  try {
    const password = "correct horse battery staple";
    const material = call("registerMaterial", { password });
    assert(material.passwordHash.startsWith("$argon2id$"), "register returns PHC verifier");
    assert(Buffer.from(material.kdfSalt, "base64").length === 16, "kdf salt is 16 bytes");
    assert(Buffer.from(material.dataKey, "base64").length === 32, "data key is 32 bytes");

    const params = parsePHC(material.passwordHash);
    const derived = call("deriveVerifier", {
      password,
      salt: Buffer.from(params.salt).toString("base64"),
      memory: params.memory,
      time: params.time,
      threads: params.threads,
    });
    assert(derived.passwordHash === material.passwordHash, "deriveVerifier reproduces the stored verifier");

    const unwrapped = call("unwrapDataKey", {
      password,
      kdfSalt: material.kdfSalt,
      wrappedKey: material.wrappedKey,
      wrapNonce: material.wrapNonce,
    });
    assert(unwrapped.dataKey === material.dataKey, "unwrapDataKey returns the data key");

    const now = call("now", {});
    const payload = {
      kind: "card",
      title: "Bank",
      metadata: "personal",
      card: { number: "0000123412341234", holder: "A B", expiry: "12/30", cvv: "123", bank_name: "Bank" },
    };
    const encrypted = call("encryptEntry", {
      dataKey: material.dataKey,
      login: "alice",
      id: "secret-1",
      payload,
      updatedAt: now.rfc3339,
      deleted: false,
    });
    assert(Buffer.from(encrypted.ciphertext, "base64").length > 0, "encryptEntry returns ciphertext");
    assert(encrypted.clientUpdatedUnixMs === now.unixMs, "client timestamp matches now");

    const decrypted = call("decryptEntry", {
      dataKey: material.dataKey,
      login: "alice",
      id: "secret-1",
      ciphertext: encrypted.ciphertext,
      nonce: encrypted.nonce,
      clientUpdatedUnixMs: encrypted.clientUpdatedUnixMs,
    });
    assert(decrypted.payload.title === "Bank", "decryptEntry restores the title");
    assert(decrypted.payload.card.number === "0000123412341234", "card number keeps leading zeroes");
    assert(decrypted.deleted === false, "decrypted entry is not deleted");

    const wrong = (() => {
      try {
        call("decryptEntry", {
          dataKey: material.dataKey,
          login: "alice",
          id: "secret-2",
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          clientUpdatedUnixMs: encrypted.clientUpdatedUnixMs,
        });
        return false;
      } catch (e) {
        return true;
      }
    })();
    assert(wrong, "decryptEntry rejects a mismatched record id (AAD binding)");

    const totp = call("otp", { secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30, counter: 0 });
    assert(/^\d{6}$/.test(totp.code), "TOTP returns six digits");

    const hotp = call("otp", { secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 0, counter: 5 });
    assert(/^\d{6}$/.test(hotp.code) && hotp.nextCounter === 6, "HOTP increments the counter");

    const id = call("newId", {});
    assert(id.id.length > 0, "newId returns an id");

    console.log(failures === 0 ? "ALL PASSED" : failures + " FAILURES");
    process.exit(failures === 0 ? 0 : 1);
  } catch (err) {
    console.error("ERROR:", err.message);
    process.exit(1);
  }
}

globalThis.onGophkeeperReady = () => setTimeout(run, 0);
const wasmPath = path.resolve(__dirname, "..", "dist", "crypto.wasm");
WebAssembly.instantiate(fs.readFileSync(wasmPath), go.importObject)
  .then((result) => go.run(result.instance))
  .catch((err) => {
    console.error("WASM load failed:", err);
    process.exit(1);
  });
