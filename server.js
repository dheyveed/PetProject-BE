require("dotenv").config();

const { createApp } = require("./src/app");
const { getConfig } = require("./src/config");
const { createDatabase } = require("./src/database");
const { createMailer } = require("./src/mailer");

// Connect dependencies before listening so requests never arrive without a database.
async function start() {
    const config = getConfig();
    const database = await createDatabase(config.mongodbUri, config.mongodbDatabase);
    const mailer = createMailer(config.smtp);
    const app = createApp({ database, config, mailer });

    if (!mailer.configured) {
        console.warn("SMTP is not configured. Account lockout emails cannot be sent.");
    }

    const server = app.listen(config.port, config.host, () => {
        console.log(`PetProject backend running at http://${config.host}:${config.port}`);
    });

    // Stop accepting requests before closing the shared database connection.
    function shutdown(signal) {
        console.log(`${signal} received; closing the server.`);
        server.close(async (error) => {
            if (error) {
                console.error("Failed to close the HTTP server:", error);
                process.exitCode = 1;
            }
            await database.close();
        });
    }

    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));
}

start().catch((error) => {
    console.error("Failed to start PetProject backend:", error);
    process.exitCode = 1;
});
