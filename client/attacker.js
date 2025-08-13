let attackerKeyPair = null;

// Reuse these utility functions from main.js (importPrivateKey, decryptWithAES)
async function importPrivateKey(base64) {
  const binary = Uint8Array.from(atob(base64), c => c.charCodeAt(0));
  return crypto.subtle.importKey(
    "pkcs8",
    binary,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["decrypt"]
  );
}

async function decryptWithAES(aesKey, ivBase64, ciphertextBase64) {
  const iv = Uint8Array.from(atob(ivBase64), c => c.charCodeAt(0));
  const ciphertext = Uint8Array.from(atob(ciphertextBase64), c => c.charCodeAt(0));
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
  return new TextDecoder().decode(decrypted);
}

async function loginAttacker() {
  const password = document.getElementById("password").value.trim();
  if (!password) return alert("Enter attacker password");

  const res = await fetch("http://localhost:3000/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user: "attacker", password })
  });

  const data = await res.json();
  if (!data.success) return alert("Login failed");

  const privateKeyBase64 = localStorage.getItem("attacker_privateKey");
  if (!privateKeyBase64) return alert("Attacker private key not found in localStorage");

  attackerKeyPair = {
    privateKey: await importPrivateKey(privateKeyBase64)
  };

  alert("Attacker logged in!");
}

async function fetchAllMessages() {
  if (!attackerKeyPair) return alert("Login first");

  const res = await fetch("http://localhost:3000/api/messages/attacker");
  const messages = await res.json();

  const output = [];

  for (const msg of messages) {
    // Skip spoofed messages (those attacker resent)
    if (msg.spoofed) {
      output.push(`From: ${msg.from} → To: ${msg.to}\nMessage: ✳️ Spoofed by attacker\n`);
      continue;
    }

    try {
      const encryptedAESKey = Uint8Array.from(atob(msg.encryptedAESKey), c => c.charCodeAt(0));
      const rawAES = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        attackerKeyPair.privateKey,
        encryptedAESKey
      );

      const aesKey = await crypto.subtle.importKey(
        "raw",
        rawAES,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );

      const decrypted = await decryptWithAES(aesKey, msg.iv, msg.encryptedMessage);
      output.push(`From: ${msg.from} → To: ${msg.to}\nMessage: ${decrypted}\n`);
    } catch (e) {
      output.push(`From: ${msg.from} → To: ${msg.to}\nMessage: 🔒 Cannot decrypt\n`);
    }
  }

  document.getElementById("messages").textContent = output.join("\n----------------------\n");
}

async function resendModifiedMessage(originalMsg, newContent) {
  if (!attackerKeyPair) return alert("Login first");

  // Use original recipient's public key (not always bob)
  const pubKeyRes = await fetch(`http://localhost:3000/api/publicKey/${originalMsg.to}`, {
    headers: { "X-Requesting-User": "attacker" }
  });
  const { publicKey: recipientPublicKeyBase64 } = await pubKeyRes.json();

  const binaryKey = Uint8Array.from(atob(recipientPublicKeyBase64), c => c.charCodeAt(0));
  const recipientPublicKey = await crypto.subtle.importKey(
    "spki",
    binaryKey,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );

  // Generate a new AES key
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encoded = new TextEncoder().encode(newContent);
  const encryptedContent = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, encoded);
  const encryptedMessage = btoa(String.fromCharCode(...new Uint8Array(encryptedContent)));

  const rawAES = await crypto.subtle.exportKey("raw", aesKey);
  const encryptedAES = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, recipientPublicKey, rawAES);
  const encryptedAESKey = btoa(String.fromCharCode(...new Uint8Array(encryptedAES)));

  const ivBase64 = btoa(String.fromCharCode(...iv));

  const payload = {
    to: originalMsg.to,
    from: originalMsg.from,
    encryptedMessage,
    encryptedAESKey,
    iv: ivBase64,
    spoofed: true // mark message as spoofed
  };

  await fetch("http://localhost:3000/api/messages", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });

  alert("📨 Modified message sent.");
}

// ✅ New MITM function: intercept, modify, and resend
async function interceptAndModify() {
  if (!attackerKeyPair) return alert("Login first");

  const res = await fetch("http://localhost:3000/api/messages/attacker");
  const messages = await res.json();

  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    try {
      const encryptedAESKey = Uint8Array.from(atob(msg.encryptedAESKey), c => c.charCodeAt(0));
      const rawAES = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        attackerKeyPair.privateKey,
        encryptedAESKey
      );

      const aesKey = await crypto.subtle.importKey(
        "raw",
        rawAES,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );

      const decrypted = await decryptWithAES(aesKey, msg.iv, msg.encryptedMessage);

      const modified = prompt(`Original message:\n"${decrypted}"\n\nEnter modified message:`);

      if (modified !== null) {
        await resendModifiedMessage(msg, modified);
        await deleteMessage(i); // 🗑️ Delete the original intercepted message
      }
    } catch (e) {
      console.warn("Decryption failed or message skipped.");
    }
  }
}

// ✅ New helper: delete message at a given index
async function deleteMessage(index) {
  if (!attackerKeyPair) return alert("Login first");

  const res = await fetch(`http://localhost:3000/api/messages/${index}`, {
    method: "DELETE"
  });

  if (res.ok) {
    alert(`🗑️ Message at index ${index} deleted successfully`);
  } else {
    const data = await res.json();
    alert(`❌ Failed to delete message: ${data.error}`);
  }
}
