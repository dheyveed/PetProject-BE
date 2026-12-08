const { MongoClient } = require("mongodb");

// Open the configured MongoDB deployment and establish account and session indexes.
async function createDatabase(uri, databaseName) {
    if (!uri) {
        throw new Error("Set MONGODB_URI in the backend .env file.");
    }

    const client = new MongoClient(uri);
    try {
        await client.connect();
        const database = client.db(databaseName);
        await Promise.all([
            database.collection("users").createIndex({ email: 1 }, { unique: true }),
            database.collection("users").createIndex({ username: 1 }, { unique: true }),
            database.collection("sessions").createIndex({ user_id: 1 })
        ]);

        return {
            users: database.collection("users"),
            sessions: database.collection("sessions"),
            loginAttempts: database.collection("login_attempts"),
            close: () => client.close()
        };
    } catch (error) {
        // Avoid leaving a client open when connection or index setup fails.
        await client.close();
        throw error;
    }
}

module.exports = { createDatabase };
