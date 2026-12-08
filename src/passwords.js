const { createHash, randomBytes, scrypt: scryptCallback, timingSafeEqual } = require("node:crypto");
const { promisify } = require("node:util");

const scrypt = promisify(scryptCallback);

// Store a fresh random salt with each password-derived key.
async function hashPassword(password) {
    const salt = randomBytes(16).toString("hex");
    const derivedKey = await scrypt(password, salt, 64);

    return {
        salt,
        hash: derivedKey.toString("hex")
    };
}

// Validate the stored format before constant-time comparison of derived keys.
async function verifyPassword(password, salt, expectedHash) {
    if (typeof expectedHash !== "string" || !/^[\da-f]{128}$/i.test(expectedHash)) {
        return false;
    }

    const expectedKey = Buffer.from(expectedHash, "hex");
    const actualKey = await scrypt(password, salt, expectedKey.length);

    return timingSafeEqual(actualKey, expectedKey);
}

// Persist only a digest of the random browser token in the sessions collection.
function hashSessionToken(token) {
    return createHash("sha256").update(token).digest("hex");
}

module.exports = { hashPassword, verifyPassword, hashSessionToken };
