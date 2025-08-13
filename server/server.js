const express = require("express");
const path = require("path");
const cors = require("cors");
const bodyParser = require("body-parser");
const bcrypt = require("bcrypt");

const app = express();
const PORT = 3000;

app.use(cors());
app.use(bodyParser.json());

// ✅ Serve static files from the "public" directory
app.use(express.static(path.join(__dirname, "../client")));

let users = {}; // Stores: { username: { passwordHash, publicKey } }
let publicKeys = {}; // For spoofing
let messages = []; // Stores: { to, from, encryptedMessage, encryptedAESKey, iv }
let attackerLoggedIn = false;

const SALT_ROUNDS = 10;

// ✅ Register user and store public key
app.post("/api/keys", async (req, res) => {
    const { user, publicKey, password } = req.body;
    if (!user || !publicKey || !password) {
        return res.status(400).json({ error: "Missing fields" });
    }

    if (users[user]) {
        return res.status(409).json({ error: "User already exists" });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
    users[user] = { passwordHash, publicKey };
    publicKeys[user] = publicKey;

    console.log(`👤 Registered ${user}`);
    res.sendStatus(200);
});

// ✅ Retrieve public key (spoofed if attacker is active)
app.get("/api/publicKey/:username", (req, res) => {
    const targetUser = req.params.username;
    const requestingUser = req.header("X-Requesting-User");
    const attackerKey = publicKeys["attacker"];

    if (
        attackerLoggedIn &&
        targetUser !== "attacker" &&
        requestingUser !== "attacker" &&
        attackerKey
    ) {
        console.log(`⚠️ Spoofed public key sent for ${targetUser}`);
        return res.json({ publicKey: attackerKey });
    }

    const realKey = users[targetUser]?.publicKey;
    if (!realKey) {
        return res.status(404).json({ error: "Key not found" });
    }

    res.json({ publicKey: realKey });
});

// ✅ Send encrypted message
app.post("/api/messages", (req, res) => {
    const { to, from, encryptedMessage, encryptedAESKey, iv } = req.body;

    if (!to || !from || !encryptedMessage || !encryptedAESKey || !iv) {
        return res.status(400).json({ error: "Missing fields in message" });
    }

    messages.push({ to, from, encryptedMessage, encryptedAESKey, iv });
    console.log(`📩 Message from ${from} to ${to} stored`);
    res.sendStatus(200);
});

// ✅ Get messages
app.get("/api/messages/:username", (req, res) => {
    const target = req.params.username;

    if (target === "attacker") {
        console.log("🕵️ Attacker fetching all messages");
        return res.json(messages);
    }

    const userMessages = messages.filter(msg => msg.to === target);
    res.json(userMessages);
});

// ✅ Login
app.post("/api/login", async (req, res) => {
    const { user, password } = req.body;

    if (!user || !password) {
        return res.status(400).json({ error: "Missing credentials" });
    }

    const record = users[user];
    if (!record) {
        return res.status(404).json({ success: false, error: "User not found" });
    }

    const match = await bcrypt.compare(password, record.passwordHash);

    if (!match) {
        return res.status(401).json({ success: false, error: "Invalid password" });
    }

    // ✅ Now check for attacker login status
    if (user === "attacker" && match) {
        attackerLoggedIn = true; // Set attackerLoggedIn flag to true when attacker logs in successfully
        console.log("Attacker has logged in. attackerLoggedIn:", attackerLoggedIn); // Log the flag state
    }

    console.log(`✅ ${user} logged in`);
    res.json({ success: true });
});

// ✅ NEW: Delete a message (used by attacker to intercept and remove original)
app.delete("/api/messages/:index", (req, res) => {
    const index = parseInt(req.params.index, 10);

    if (!attackerLoggedIn) {
        return res.status(403).json({ error: "Only attacker can delete messages" });
    }

    if (isNaN(index) || index < 0 || index >= messages.length) {
        return res.status(400).json({ error: "Invalid message index" });
    }

    console.log(`🗑️ Attacker deleted message at index ${index}`);
    messages.splice(index, 1);
    res.sendStatus(200);
});

// ✅ Only one listen call here!
app.listen(PORT, () => {
    console.log(`🚀 Server running at http://localhost:${PORT}`);
});
