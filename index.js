import crypto from "node:crypto";

const utf8ToBuffer = (s) => Buffer.from(s, "utf8");
const bufferToBase64 = (b) => Buffer.from(b).toString("base64");
const base64ToBuffer = (s) => Buffer.from(s, "base64");

function aesGcmEncrypt(plaintext) {
  const key = crypto.randomBytes(32);         // 256 bits
  const iv = crypto.randomBytes(12);          // 96 bits (recomendado para GCM)
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    key: bufferToBase64(key),
    iv: bufferToBase64(iv),
    authTag: bufferToBase64(authTag),
    ciphertext: bufferToBase64(ciphertext),
  };
}

function aesGcmDecrypt({ key, iv, authTag, ciphertext }) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", base64ToBuffer(key), base64ToBuffer(iv));
  decipher.setAuthTag(base64ToBuffer(authTag));
  const plaintext = Buffer.concat([
    decipher.update(base64ToBuffer(ciphertext)),
    decipher.final(),
  ]);
  return plaintext.toString("utf8");
}

function generateRsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding:  { type: "spki",  format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKey, privateKey };
}

function rsaOaepEncrypt(publicKeyPem, message) {
  const encrypted = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    utf8ToBuffer(message)
  );
  return bufferToBase64(encrypted);
}

function rsaOaepDecrypt(privateKeyPem, base64Ciphertext) {
  const decrypted = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    base64ToBuffer(base64Ciphertext)
  );
  return decrypted.toString("utf8");
}

function hybridEncrypt(publicKeyPem, plaintext) {
  // Passo A: cifra simétrica
  const aes = aesGcmEncrypt(plaintext);

  const encKey = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    base64ToBuffer(aes.key)
  );

  return {
    encAesKey: bufferToBase64(encKey),
    iv: aes.iv,
    authTag: aes.authTag,
    ciphertext: aes.ciphertext,
  };
}

function hybridDecrypt(privateKeyPem, payload) {
  const { encAesKey, iv, authTag, ciphertext } = payload;

  const aesKey = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    base64ToBuffer(encAesKey)
  );

  const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, base64ToBuffer(iv));
  decipher.setAuthTag(base64ToBuffer(authTag));
  const plaintext = Buffer.concat([
    decipher.update(base64ToBuffer(ciphertext)),
    decipher.final(),
  ]);
  return plaintext.toString("utf8");
}

(function demo() {
  const message = "Mensagem secreta: pão com mortadela";

  console.log("=== 1) SIMÉTRICA (AES-256-GCM) ===");
  const aesEncrypted = aesGcmEncrypt(message);
  console.log("Payload AES:", aesEncrypted);
  const aesDecrypted = aesGcmDecrypt(aesEncrypted);
  console.log("Decifrado AES:", aesDecrypted, "\n");

  console.log("=== 2) ASSIMÉTRICA (RSA-OAEP) ===");
  const { publicKey, privateKey } = generateRsaKeyPair();
  const rsaEncrypted = rsaOaepEncrypt(publicKey, message);
  console.log("Ciphertext RSA (base64):", rsaEncrypted);
  const rsaDecrypted = rsaOaepDecrypt(privateKey, rsaEncrypted);
  console.log("Decifrado RSA:", rsaDecrypted, "\n");

  console.log("=== 3) HÍBRIDA (AES + RSA-OAEP) ===");
  const hybridPayload = hybridEncrypt(publicKey, message);
  console.log("Payload Híbrido:", hybridPayload);
  const hybridDecrypted = hybridDecrypt(privateKey, hybridPayload);
  console.log("Decifrado Híbrido:", hybridDecrypted, "\n");
})();
