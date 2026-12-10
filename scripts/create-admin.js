require("dotenv").config();

const { randomUUID } = require("node:crypto");
const { getConfig } = require("../src/config");
const { createDatabase } = require("../src/database");
const { hashPassword } = require("../src/passwords");

// Bootstrap the first privileged account from private environment configuration.
async function main() {
    const config = getConfig();
    const email = process.env.ADMIN_EMAIL
        ? process.env.ADMIN_EMAIL.trim().toLowerCase()
        : "";
    const username = (process.env.ADMIN_USERNAME || "platformadmin").trim().toLowerCase();
    const fullName = (process.env.ADMIN_NAME || "Platform Administrator").trim();
    const password = process.env.ADMIN_PASSWORD || "";

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new Error("Set a valid ADMIN_EMAIL in the backend .env file.");
    }
    if (password.length < 12 || password.length > 128) {
        throw new Error("ADMIN_PASSWORD must be between 12 and 128 characters.");
    }

    const database = await createDatabase(config.mongodbUri, config.mongodbDatabase);
    try {
        const existing = await database.users.findOne({
            $or: [{ email }, { username }]
        });
        if (existing) {
            throw new Error("An account already uses that admin email or username.");
        }

        const credentials = await hashPassword(password);
        await database.users.insertOne({
            _id: randomUUID(),
            full_name: fullName,
            username,
            email,
            role: "platform-admin",
            is_active: true,
            password_salt: credentials.salt,
            password_hash: credentials.hash,
            created_at: Date.now()
        });

        console.log(`Platform admin account created for ${email}.`);
    } finally {
        await database.close();
    }
}

main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
});
