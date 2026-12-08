const path = require("node:path");

// Reject malformed numeric environment values instead of silently changing service behavior.
function positiveInteger(value, fallback, name) {
    if (value === undefined || value === "") {
        return fallback;
    }

    const parsed = Number(value);
    if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        throw new Error(`${name} must be a positive integer.`);
    }

    return parsed;
}

// Resolve process environment values once into the configuration consumed by app startup.
function getConfig(env = process.env) {
    const projectRoot = path.resolve(__dirname, "..", "..");
    const sessionIdleMinutes = positiveInteger(
        env.SESSION_IDLE_MINUTES,
        30,
        "SESSION_IDLE_MINUTES"
    );

    return {
        host: env.HOST || "127.0.0.1",
        port: positiveInteger(env.PORT, 3000, "PORT"),
        nodeEnvironment: env.NODE_ENV || "development",
        mongodbUri: env.MONGODB_URI || "",
        mongodbDatabase: env.MONGODB_DATABASE || "petproject",
        frontendDirectory: env.FRONTEND_DIR
            ? path.resolve(env.FRONTEND_DIR)
            : path.join(projectRoot, "PetProject FE"),
        maxFailedLoginAttempts: positiveInteger(
            env.LOGIN_MAX_FAILED_ATTEMPTS,
            5,
            "LOGIN_MAX_FAILED_ATTEMPTS"
        ),
        lockoutMinutes: positiveInteger(
            env.LOGIN_LOCKOUT_MINUTES,
            15,
            "LOGIN_LOCKOUT_MINUTES"
        ),
        sessionIdleMinutes,
        sessionIdleMilliseconds: sessionIdleMinutes * 60 * 1000,
        sessionCookieName: env.SESSION_COOKIE_NAME || "petproject_session",
        secureCookies: env.NODE_ENV === "production",
        smtp: {
            host: env.SMTP_HOST || "",
            port: positiveInteger(env.SMTP_PORT, 587, "SMTP_PORT"),
            secure: env.SMTP_SECURE === "true",
            user: env.SMTP_USER || "",
            password: env.SMTP_PASSWORD || "",
            from: env.SMTP_FROM || ""
        }
    };
}

module.exports = { getConfig, positiveInteger };
