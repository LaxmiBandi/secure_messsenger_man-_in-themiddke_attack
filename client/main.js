let userKeyPair = null;
let currentUser = "";

// -----------------------------
// RSA Functions
// -----------------------------
async function generateRSAKeys() {
    return crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["encrypt", "decrypt"]
    );
}

async function exportPublicKey(key) {
    const exported = await crypto.subtle.exportKey("spki", key);
    return btoa(String.fromCharCode(...new Uint8Array(exported)));
}

async function exportPrivateKey(key) {
    const exported = await crypto.subtle.exportKey("pkcs8", key);
    return btoa(String.fromCharCode(...new Uint8Array(exported)));
}

async function importPublicKey(base64) {
    const binary = Uint8Array.from(atob(base64), c => c.charCodeAt(0));
    return crypto.subtle.importKey(
        "spki",
        binary,
        { name: "RSA-OAEP", hash: "SHA-256" },
        true,
        ["encrypt"]
    );
}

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

// -----------------------------
// AES Functions
// -----------------------------
async function generateAESKey() {
    return crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
}

async function encryptWithAES(aesKey, message) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(message);
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, encoded);
    return {
        iv: btoa(String.fromCharCode(...iv)),
        ciphertext: btoa(String.fromCharCode(...new Uint8Array(ciphertext)))
    };
}

async function decryptWithAES(aesKey, ivBase64, ciphertextBase64) {
    const iv = Uint8Array.from(atob(ivBase64), c => c.charCodeAt(0));
    const ciphertext = Uint8Array.from(atob(ciphertextBase64), c => c.charCodeAt(0));
    const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ciphertext);
    return new TextDecoder().decode(decrypted);
}

// -----------------------------
// Register
// -----------------------------
async function register() {
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value.trim();

    if (!username || !password) return alert("Username and password are required");

    const keyPair = await generateRSAKeys();
    const publicKey = await exportPublicKey(keyPair.publicKey);
    const privateKey = await exportPrivateKey(keyPair.privateKey);

    // Save locally
    localStorage.setItem(`${username}_publicKey`, publicKey);
    localStorage.setItem(`${username}_privateKey`, privateKey);

    // Register with server
    const res = await fetch("http://localhost:3000/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: username, password, publicKey })
    });

    if (res.ok) {
        alert("✅ Registered successfully! Now log in.");
    } else {
        const err = await res.json();
        alert("❌ Registration failed: " + err.error);
    }
}

// -----------------------------
// Login
// -----------------------------
async function login() {
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value.trim();

    if (!username || !password) {
        return alert("Username and password are required");
    }

    const authRes = await fetch("http://localhost:3000/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: username, password })
    });

    const authData = await authRes.json();
    if (!authData.success) {
        return alert("Login failed: " + (authData.error || "Unknown error"));
    }

    // Load private key from localStorage
    const privateKeyBase64 = localStorage.getItem(`${username}_privateKey`);
    if (!privateKeyBase64) return alert("🔐 Private key not found. Please re-register.");

    const privateKey = await importPrivateKey(privateKeyBase64);
    userKeyPair = { privateKey };
    currentUser = username;

    alert(`✅ Logged in as ${username}`);
}

// -----------------------------
// Send Message
// -----------------------------
async function sendMessage() {
    const to = document.getElementById("to").value.trim();
    const message = document.getElementById("message").value.trim();

    if (!to || !message) return alert("To and message fields are required");

    const res = await fetch(`http://localhost:3000/api/publicKey/${to}`);
    if (!res.ok) return alert(`Public key for ${to} not found`);
    
    const { publicKey: recipientKeyBase64 } = await res.json();
    const publicKey = await importPublicKey(recipientKeyBase64);

    const aesKey = await generateAESKey();
    const encryptedAESKey = await encryptAESKey(publicKey, aesKey);
    const { iv, ciphertext } = await encryptWithAES(aesKey, message);

    const payload = {
        to,
        from: currentUser,
        encryptedMessage: ciphertext,
        encryptedAESKey,
        iv
    };

    await fetch("http://localhost:3000/api/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });

    alert("📩 Encrypted message sent!");
    document.getElementById("message").value = "";
}

// -----------------------------
// Get Messages
// -----------------------------
async function getMessages() {
    if (!currentUser) return alert("Please login first");

    const res = await fetch(`http://localhost:3000/api/messages/${currentUser}`);
    const messages = await res.json();

    const inbox = document.getElementById("inbox");
    inbox.innerHTML = "";

    if (messages.length === 0) {
        inbox.innerHTML = "<p>No messages available.</p>";
    } else {
        for (const msg of messages) {
            try {
                const encryptedAESKey = Uint8Array.from(atob(msg.encryptedAESKey), c => c.charCodeAt(0));
                const rawAES = await crypto.subtle.decrypt(
                    { name: "RSA-OAEP" },
                    userKeyPair.privateKey,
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
                inbox.innerHTML += `<p><strong>${msg.from}:</strong> ${decrypted}</p>`;
            } catch (err) {
                console.error("❌ Decryption failed", err);
                inbox.innerHTML += `<p><strong>${msg.from}:</strong> 🔒 (cannot decrypt)</p>`;
            }
        }
    }
}

// -----------------------------
// Encrypt AES Key with RSA
// -----------------------------
async function encryptAESKey(publicKey, aesKey) {
    const raw = await crypto.subtle.exportKey("raw", aesKey);
    const encrypted = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, raw);
    return btoa(String.fromCharCode(...new Uint8Array(encrypted)));
}
