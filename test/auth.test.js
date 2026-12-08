const assert = require("node:assert/strict");
const { once } = require("node:events");
const path = require("node:path");
const { after, before, test } = require("node:test");
const { randomUUID } = require("node:crypto");
const { MongoMemoryServer } = require("mongodb-memory-server");
const { createApp } = require("../src/app");
const { createDatabase } = require("../src/database");
const { hashPassword } = require("../src/passwords");

let mongoServer;

// Exercise MongoDB query and update-pipeline behavior without relying on an Atlas account.
before(async () => {
    mongoServer = await MongoMemoryServer.create();
}, { timeout: 120_000 });

after(async () => {
    if (mongoServer) {
        await mongoServer.stop();
    }
});

async function createTestServer(testContext, overrides = {}) {
    let timestamp = Date.now();
    // Each test receives an isolated database while sharing the temporary MongoDB process.
    const database = await createDatabase(mongoServer.getUri(), `test_${randomUUID()}`);
    const sessionIdleMinutes = overrides.sessionIdleMinutes === undefined
        ? 15
        : overrides.sessionIdleMinutes;
    const config = {
        host: "127.0.0.1",
        port: 0,
        nodeEnvironment: "test",
        frontendDirectory: path.resolve(__dirname, "..", "..", "PetProject FE"),
        maxFailedLoginAttempts: 3,
        lockoutMinutes: 1,
        sessionIdleMinutes,
        sessionIdleMilliseconds: sessionIdleMinutes * 60 * 1000,
        sessionCookieName: "petproject_test_session",
        secureCookies: false,
        ...overrides
    };
    const notifications = [];
    const mailer = {
        configured: true,
        async sendLockoutNotification(notification) {
            notifications.push(notification);
        }
    };
    const app = createApp({
        database,
        config,
        mailer,
        now: () => timestamp
    });
    const server = app.listen(0, "127.0.0.1");
    await once(server, "listening");

    testContext.after(async () => {
        await new Promise((resolve) => server.close(resolve));
        await database.close();
    });

    return {
        database,
        notifications,
        baseUrl: `http://127.0.0.1:${server.address().port}`,
        advanceTime(milliseconds) {
            timestamp += milliseconds;
        }
    };
}

async function postJson(baseUrl, route, body, cookie) {
    const headers = { "Content-Type": "application/json" };
    if (cookie) {
        headers.Cookie = cookie;
    }

    return fetch(`${baseUrl}${route}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body)
    });
}

function sessionCookie(response) {
    const cookieHeader = response.headers.get("set-cookie");
    assert.ok(cookieHeader, "expected the response to set a session cookie");
    return cookieHeader.split(";")[0];
}

async function registerPortfolioUser(baseUrl, overrides = {}) {
    return postJson(baseUrl, "/api/auth/register", {
        fullName: "Test Portfolio User",
        username: "test.user",
        email: "user@example.com",
        password: "correct-horse-123",
        confirmPassword: "correct-horse-123",
        termsAccepted: true,
        ...overrides
    });
}

test("signup creates a portfolio user and starts a secure session cookie", async (t) => {
    const app = await createTestServer(t);
    const response = await registerPortfolioUser(app.baseUrl);
    const result = await response.json();

    assert.equal(response.status, 201);
    assert.equal(result.success, true);
    assert.equal(result.user.role, "portfolio-user");
    assert.match(response.headers.get("set-cookie"), /HttpOnly/i);
    assert.match(response.headers.get("set-cookie"), /SameSite=Lax/i);

    const cookie = sessionCookie(response);
    const sessionResponse = await fetch(`${app.baseUrl}/api/auth/me`, {
        headers: { Cookie: cookie }
    });
    const sessionResult = await sessionResponse.json();
    assert.equal(sessionResponse.status, 200);
    assert.equal(sessionResult.user.email, "user@example.com");
});

test("signup rejects unaccepted terms and duplicate accounts", async (t) => {
    const app = await createTestServer(t);
    const missingConsent = await registerPortfolioUser(app.baseUrl, { termsAccepted: false });
    assert.equal(missingConsent.status, 400);

    const first = await registerPortfolioUser(app.baseUrl);
    assert.equal(first.status, 201);
    const duplicate = await registerPortfolioUser(app.baseUrl);
    assert.equal(duplicate.status, 409);
});

test("login accepts usernames and email addresses as the identifier", async (t) => {
    const app = await createTestServer(t);
    const registration = await registerPortfolioUser(app.baseUrl);
    assert.equal(registration.status, 201);

    for (const username of ["TEST.USER", "USER@EXAMPLE.COM"]) {
        const response = await postJson(app.baseUrl, "/api/auth/login", {
            username,
            password: "correct-horse-123"
        });
        const result = await response.json();

        assert.equal(response.status, 200);
        assert.equal(result.user.username, "test.user");
        assert.ok(response.headers.get("set-cookie"));
    }
});

test("failed logins lock accounts, notify the owner, and unlock after the configured period", async (t) => {
    const app = await createTestServer(t);
    const registration = await registerPortfolioUser(app.baseUrl);
    assert.equal(registration.status, 201);

    const firstFailure = await postJson(app.baseUrl, "/api/auth/login", {
        email: "user@example.com",
        password: "wrong-password"
    });
    assert.equal(firstFailure.status, 401);

    const secondFailure = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.user",
        password: "wrong-password"
    });
    assert.equal(secondFailure.status, 401);

    const lockout = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.user",
        password: "wrong-password"
    });
    assert.equal(lockout.status, 423);
    assert.equal(app.notifications.length, 1);
    assert.equal(app.notifications[0].email, "user@example.com");

    const blockedCorrectPassword = await postJson(app.baseUrl, "/api/auth/login", {
        email: "user@example.com",
        password: "correct-horse-123"
    });
    assert.equal(blockedCorrectPassword.status, 423);

    app.advanceTime(60 * 1000 + 1);
    const unlockedLogin = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.user",
        password: "correct-horse-123"
    });
    const result = await unlockedLogin.json();
    assert.equal(unlockedLogin.status, 200);
    assert.equal(result.user.role, "portfolio-user");
});

test("concurrent failed logins count toward the configured lockout threshold", async (t) => {
    const app = await createTestServer(t, { maxFailedLoginAttempts: 5 });
    const registration = await registerPortfolioUser(app.baseUrl);
    assert.equal(registration.status, 201);

    const responses = await Promise.all(Array.from({ length: 5 }, () => (
        postJson(app.baseUrl, "/api/auth/login", {
            email: "user@example.com",
            password: "wrong-password"
        })
    )));

    assert.ok(responses.some((response) => response.status === 423));
    const attempts = await app.database.loginAttempts.findOne({ _id: "user@example.com" });
    assert.equal(attempts.failed_attempts, 5);
    assert.equal(app.notifications.length, 1);
});

test("inactive sessions expire and role-protected admin data rejects portfolio users", async (t) => {
    const app = await createTestServer(t, { sessionIdleMilliseconds: 1000 });
    const registration = await registerPortfolioUser(app.baseUrl);
    const userCookie = sessionCookie(registration);

    const forbidden = await fetch(`${app.baseUrl}/api/admin/dashboard`, {
        headers: { Cookie: userCookie }
    });
    assert.equal(forbidden.status, 403);

    app.advanceTime(1001);
    const expired = await fetch(`${app.baseUrl}/api/auth/me`, {
        headers: { Cookie: userCookie }
    });
    assert.equal(expired.status, 401);
});

test("admin bootstrap role can access the admin API and dashboard route", async (t) => {
    const app = await createTestServer(t);
    const credentials = await hashPassword("admin-password-long-123");
    await app.database.users.insertOne({
        _id: randomUUID(),
        full_name: "Test Administrator",
        username: "test.admin",
        email: "admin@example.com",
        role: "platform-admin",
        password_salt: credentials.salt,
        password_hash: credentials.hash,
        created_at: Date.now()
    });

    const login = await postJson(app.baseUrl, "/api/auth/login", {
        email: "admin@example.com",
        password: "admin-password-long-123"
    });
    const result = await login.json();
    const cookie = sessionCookie(login);
    assert.equal(result.user.role, "platform-admin");

    const dashboard = await fetch(`${app.baseUrl}/api/admin/dashboard`, {
        headers: { Cookie: cookie }
    });
    assert.equal(dashboard.status, 200);
    assert.equal((await dashboard.json()).data.userCount, 1);

    const dashboardPage = await fetch(`${app.baseUrl}/admin_dashboard.html`, {
        headers: { Cookie: cookie },
        redirect: "manual"
    });
    assert.equal(dashboardPage.status, 200);
});
