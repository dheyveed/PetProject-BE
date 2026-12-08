const path = require("node:path");
const { randomBytes, randomUUID } = require("node:crypto");
const cookieParser = require("cookie-parser");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const helmet = require("helmet");
const { hashPassword, hashSessionToken, verifyPassword } = require("./passwords");

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_PATTERN = /^[a-zA-Z0-9._-]{3,32}$/;
// Use the same password-verification work for unknown identifiers to reduce account enumeration signals.
const DUMMY_SALT = "petproject-dummy-password-salt";
const DUMMY_HASH = "0".repeat(128);

// Normalize email addresses before lookups so registrations and logins share a canonical key.
function normalizeEmail(email) {
    return email.trim().toLowerCase();
}

// Whitelist public account fields instead of returning stored credentials or internal metadata.
function publicUser(user) {
    return {
        id: user._id,
        name: user.full_name,
        username: user.username,
        email: user.email,
        role: user.role
    };
}

// Build the API and its middleware around injected persistence and mail services.
function createApp({ database, config, mailer, now = Date.now }) {
    const app = express();
    const cookieOptions = {
        httpOnly: true,
        secure: config.secureCookies,
        sameSite: "lax",
        path: "/"
    };

    app.disable("x-powered-by");
    app.use(helmet());
    app.use(express.json({ limit: "16kb" }));
    app.use(cookieParser());

    const loginLimiter = rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 100,
        standardHeaders: true,
        legacyHeaders: false
    });
    const registrationLimiter = rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 30,
        standardHeaders: true,
        legacyHeaders: false
    });

    // Session helpers keep raw tokens only in the browser cookie; MongoDB stores their hashes.
    const clearSessionCookie = (response) => {
        response.clearCookie(config.sessionCookieName, cookieOptions);
    };

    const setSessionCookie = (response, token) => {
        response.cookie(config.sessionCookieName, token, {
            ...cookieOptions,
            maxAge: config.sessionIdleMilliseconds
        });
    };

    const createSession = async (response, user) => {
        const token = randomBytes(32).toString("base64url");
        const timestamp = now();

        await database.sessions.insertOne({
            _id: hashSessionToken(token),
            user_id: user._id,
            created_at: timestamp,
            last_activity_at: timestamp
        });

        setSessionCookie(response, token);
    };

    const loadSession = async (request, response) => {
        const token = request.cookies[config.sessionCookieName];
        if (!token) {
            return null;
        }

        const tokenHash = hashSessionToken(token);
        const session = await database.sessions.findOne({ _id: tokenHash });

        if (!session) {
            clearSessionCookie(response);
            return null;
        }

        const user = await database.users.findOne({ _id: session.user_id });
        if (!user) {
            await database.sessions.deleteOne({ _id: tokenHash });
            clearSessionCookie(response);
            return null;
        }

        const timestamp = now();
        if (timestamp - session.last_activity_at >= config.sessionIdleMilliseconds) {
            await database.sessions.deleteOne({ _id: tokenHash });
            clearSessionCookie(response);
            return null;
        }

        await database.sessions.updateOne(
            { _id: tokenHash },
            { $set: { last_activity_at: timestamp } }
        );
        setSessionCookie(response, token);

        return {
            _id: user._id,
            full_name: user.full_name,
            username: user.username,
            email: user.email,
            role: user.role
        };
    };

    // Load and refresh the session before allowing an API handler to run.
    const requireAuthentication = async (request, response, next) => {
        const user = await loadSession(request, response);
        if (!user) {
            return response.status(401).json({
                success: false,
                message: "Please log in to continue."
            });
        }

        request.user = user;
        next();
    };

    // Authorization middleware assumes authentication has already populated request.user.
    const requireRole = (role) => (request, response, next) => {
        if (request.user.role !== role) {
            return response.status(403).json({
                success: false,
                message: "You do not have permission to access this resource."
            });
        }

        next();
    };

    // An update pipeline makes each failed-attempt increment atomic across concurrent requests.
    const recordFailedAttempt = async (loginKey) => {
        const timestamp = now();
        const lockedUntil = timestamp + config.lockoutMinutes * 60 * 1000;
        const attempts = await database.loginAttempts.findOneAndUpdate(
            { _id: loginKey },
            [
                // Capture the previous state before calculating the new attempt and lockout.
                {
                    $set: {
                        __wasLocked: { $gt: [{ $ifNull: ["$locked_until", 0] }, timestamp] },
                        __wasExpired: {
                            $and: [
                                { $ne: [{ $ifNull: ["$locked_until", null] }, null] },
                                { $lte: ["$locked_until", timestamp] }
                            ]
                        },
                        __previousFailedAttempts: { $ifNull: ["$failed_attempts", 0] }
                    }
                },
                {
                    $set: {
                        failed_attempts: {
                            $cond: [
                                "$__wasLocked",
                                "$__previousFailedAttempts",
                                {
                                    $cond: [
                                        "$__wasExpired",
                                        1,
                                        { $add: ["$__previousFailedAttempts", 1] }
                                    ]
                                }
                            ]
                        },
                        locked_until: {
                            $cond: [
                                "$__wasLocked",
                                "$locked_until",
                                {
                                    $cond: [
                                        {
                                            $gte: [
                                                {
                                                    $cond: [
                                                        "$__wasExpired",
                                                        1,
                                                        { $add: ["$__previousFailedAttempts", 1] }
                                                    ]
                                                },
                                                config.maxFailedLoginAttempts
                                            ]
                                        },
                                        lockedUntil,
                                        null
                                    ]
                                }
                            ]
                        }
                    }
                }
            ],
            { upsert: true, returnDocument: "after" }
        );

        // These pipeline-only values are needed for transition detection, not persistent state.
        await database.loginAttempts.updateOne(
            { _id: loginKey },
            {
                $unset: {
                    __wasLocked: "",
                    __wasExpired: "",
                    __previousFailedAttempts: ""
                }
            }
        );

        const newlyLocked = !attempts.__wasLocked
            && attempts.locked_until === lockedUntil
            && attempts.failed_attempts >= config.maxFailedLoginAttempts;

        return {
            locked: attempts.locked_until !== null && attempts.locked_until > timestamp,
            newlyLocked,
            lockedUntil: attempts.locked_until
        };
    };

    // Redirect unauthenticated page requests to login and wrong-role users to their dashboard.
    const requirePageRole = (role) => async (request, response, next) => {
        const user = await loadSession(request, response);
        if (!user) {
            return response.redirect("/login.html?session=expired");
        }

        if (user.role !== role) {
            const destination = user.role === "platform-admin"
                ? "/admin_dashboard.html"
                : "/dashboard.html";
            return response.redirect(destination);
        }

        request.user = user;
        next();
    };

    // Centralize frontend file responses so missing files reach the shared error handler.
    const sendPage = (page) => (request, response, next) => {
        response.sendFile(path.join(config.frontendDirectory, page), (error) => {
            if (error) {
                next(error);
            }
        });
    };

    app.get("/api/health", (request, response) => {
        response.json({ success: true });
    });

    // Registration and login both create database-backed sessions after successful credentials.
    app.post("/api/auth/register", registrationLimiter, async (request, response, next) => {
        try {
            const body = request.body || {};
            const fullName = typeof body.fullName === "string" ? body.fullName.trim() : "";
            const username = typeof body.username === "string"
                ? body.username.trim().toLowerCase()
                : "";
            const email = typeof body.email === "string" ? normalizeEmail(body.email) : "";
            const password = typeof body.password === "string" ? body.password : "";
            const confirmPassword = typeof body.confirmPassword === "string"
                ? body.confirmPassword
                : "";

            if (
                !fullName || fullName.length > 100
                || !USERNAME_PATTERN.test(username)
                || !EMAIL_PATTERN.test(email) || email.length > 254
                || password.length < 8 || password.length > 128
                || password !== confirmPassword
                || body.termsAccepted !== true
            ) {
                return response.status(400).json({
                    success: false,
                    message: "Check your details, password confirmation, and terms acceptance."
                });
            }

            const existingUser = await database.users.findOne({
                $or: [{ email }, { username }]
            });
            if (existingUser) {
                return response.status(409).json({
                    success: false,
                    message: "That email or username is already registered."
                });
            }

            const credentials = await hashPassword(password);
            const user = {
                _id: randomUUID(),
                full_name: fullName,
                username,
                email,
                role: "portfolio-user",
                password_salt: credentials.salt,
                password_hash: credentials.hash,
                created_at: now()
            };

            await database.users.insertOne(user);

            await createSession(response, user);
            return response.status(201).json({
                success: true,
                message: "Account created successfully.",
                user: publicUser(user)
            });
        } catch (error) {
            if (error.code === 11000) {
                return response.status(409).json({
                    success: false,
                    message: "That email or username is already registered."
                });
            }

            next(error);
        }
    });

    app.post("/api/auth/login", loginLimiter, async (request, response, next) => {
        try {
            const body = request.body || {};
            const submittedIdentifier = typeof body.username === "string"
                ? body.username
                : typeof body.email === "string"
                    ? body.email
                    : "";
            const identifier = submittedIdentifier.trim().toLowerCase();
            const isEmail = EMAIL_PATTERN.test(identifier);
            const password = typeof body.password === "string" ? body.password : "";

            if (
                (!isEmail && !USERNAME_PATTERN.test(identifier))
                || (isEmail && identifier.length > 254)
                || !password || password.length > 128
            ) {
                return response.status(400).json({
                    success: false,
                    message: "Enter a valid username or email and password."
                });
            }

            const user = await database.users.findOne({
                $or: [{ email: identifier }, { username: identifier }]
            });
            const loginKey = user ? user.email : identifier;
            const timestamp = now();
            const attempts = await database.loginAttempts.findOne({ _id: loginKey });

            if (attempts && attempts.locked_until > timestamp) {
                return response.status(423).json({
                    success: false,
                    message: "Account temporarily locked. Please try again later."
                });
            }

            const validPassword = await verifyPassword(
                password,
                user ? user.password_salt : DUMMY_SALT,
                user ? user.password_hash : DUMMY_HASH
            );

            if (!user || !validPassword) {
                const failedAttempt = await recordFailedAttempt(loginKey);
                if (failedAttempt.locked) {
                    if (failedAttempt.newlyLocked && user) {
                        mailer.sendLockoutNotification({
                            email: user.email,
                            fullName: user.full_name,
                            lockoutMinutes: config.lockoutMinutes,
                            lockedUntil: new Date(failedAttempt.lockedUntil)
                        }).catch((error) => {
                            console.error("Failed to send account lockout notification:", error.message);
                        });
                    }
                    return response.status(423).json({
                        success: false,
                        message: "Account temporarily locked. Please try again later."
                    });
                }

                return response.status(401).json({
                    success: false,
                    message: "Invalid username or email, or password."
                });
            }

            await database.loginAttempts.deleteOne({ _id: loginKey });
            await createSession(response, user);
            return response.json({
                success: true,
                message: "Login successful.",
                user: publicUser(user)
            });
        } catch (error) {
            next(error);
        }
    });

    app.post("/api/auth/logout", async (request, response) => {
        const token = request.cookies[config.sessionCookieName];
        if (token) {
            await database.sessions.deleteOne({ _id: hashSessionToken(token) });
        }

        clearSessionCookie(response);
        response.json({ success: true });
    });

    // Session-protected APIs rely on the same authentication middleware as dashboard pages.
    app.get("/api/auth/me", requireAuthentication, (request, response) => {
        response.json({ success: true, user: publicUser(request.user) });
    });

    app.post("/api/auth/activity", requireAuthentication, (request, response) => {
        response.json({ success: true });
    });

    app.get(
        "/api/admin/dashboard",
        requireAuthentication,
        requireRole("platform-admin"),
        async (request, response) => {
            const userCount = await database.users.countDocuments();
            response.json({ success: true, data: { userCount } });
        }
    );

    // Serve role-gated pages before the general static middleware.
    app.get("/", (request, response) => response.redirect("/login.html"));
    app.get("/dashboard.html", requirePageRole("portfolio-user"), sendPage("dashboard.html"));
    app.get("/admin_dashboard.html", requirePageRole("platform-admin"), sendPage("admin_dashboard.html"));
    app.get("/portfolio.html", requirePageRole("portfolio-user"), sendPage("portfolio.html"));
    app.get(
        "/dashboard-layout/dashboard.html",
        requirePageRole("portfolio-user"),
        sendPage(path.join("dashboard-layout", "dashboard.html"))
    );

    app.use("/api", (request, response) => {
        response.status(404).json({ success: false, message: "API endpoint not found." });
    });
    app.use(express.static(config.frontendDirectory, { dotfiles: "deny" }));
    app.use((request, response) => {
        response.status(404).send("Not found");
    });
    // Keep malformed JSON responses distinct and log unexpected failures for diagnosis.
    app.use((error, request, response, next) => {
        if (response.headersSent) {
            return next(error);
        }

        if (error.type === "entity.parse.failed") {
            return response.status(400).json({
                success: false,
                message: "Request body must contain valid JSON."
            });
        }

        console.error("Unhandled backend error:", error);
        return response.status(500).json({
            success: false,
            message: "An unexpected server error occurred."
        });
    });

    return app;
}

module.exports = { createApp, EMAIL_PATTERN, USERNAME_PATTERN };
