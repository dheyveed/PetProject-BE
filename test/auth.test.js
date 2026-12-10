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
    const firstFailureResult = await firstFailure.json();
    assert.equal(firstFailureResult.attemptsRemaining, 2);
    assert.match(firstFailureResult.message, /2 login attempts remain/);

    const secondFailure = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.user",
        password: "wrong-password"
    });
    assert.equal(secondFailure.status, 401);
    const secondFailureResult = await secondFailure.json();
    assert.equal(secondFailureResult.attemptsRemaining, 1);
    assert.match(secondFailureResult.message, /1 login attempt remains/);

    const lockout = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.user",
        password: "wrong-password"
    });
    assert.equal(lockout.status, 423);
    const lockoutResult = await lockout.json();
    assert.equal(lockoutResult.failedAttempts, 3);
    assert.equal(lockoutResult.attemptsRemaining, 0);
    assert.match(lockoutResult.message, /after 3 failed login attempts/);
    assert.equal(app.notifications.length, 1);
    assert.equal(app.notifications[0].email, "user@example.com");

    const blockedCorrectPassword = await postJson(app.baseUrl, "/api/auth/login", {
        email: "user@example.com",
        password: "correct-horse-123"
    });
    assert.equal(blockedCorrectPassword.status, 423);
    const blockedResult = await blockedCorrectPassword.json();
    assert.equal(blockedResult.attemptsRemaining, 0);
    assert.match(blockedResult.message, /after 3 failed login attempts/);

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

test("admin APIs and pages reject unauthenticated and portfolio users", async (t) => {
    const app = await createTestServer(t, { sessionIdleMilliseconds: 1000 });
    const unauthenticatedApi = await fetch(`${app.baseUrl}/api/admin/dashboard`);
    assert.equal(unauthenticatedApi.status, 401);

    const unauthenticatedPage = await fetch(`${app.baseUrl}/admin_dashboard.html`, {
        redirect: "manual"
    });
    assert.equal(unauthenticatedPage.status, 302);
    assert.equal(unauthenticatedPage.headers.get("location"), "/login.html?session=expired");
    const unauthenticatedPortfolioPage = await fetch(`${app.baseUrl}/index.html`, {
        redirect: "manual"
    });
    assert.equal(unauthenticatedPortfolioPage.status, 302);
    assert.equal(
        unauthenticatedPortfolioPage.headers.get("location"),
        "/login.html?session=expired"
    );

    const registration = await registerPortfolioUser(app.baseUrl);
    const userCookie = sessionCookie(registration);
    const portfolioPage = await fetch(`${app.baseUrl}/index.html`, {
        headers: { Cookie: userCookie },
        redirect: "manual"
    });
    assert.equal(portfolioPage.status, 200);

    const forbidden = await fetch(`${app.baseUrl}/api/admin/dashboard`, {
        headers: { Cookie: userCookie }
    });
    assert.equal(forbidden.status, 403);

    const forbiddenPage = await fetch(`${app.baseUrl}/admin_dashboard.html`, {
        headers: { Cookie: userCookie },
        redirect: "manual"
    });
    assert.equal(forbiddenPage.status, 302);
    assert.equal(forbiddenPage.headers.get("location"), "/index.html");

    app.advanceTime(1001);
    const expired = await fetch(`${app.baseUrl}/api/auth/me`, {
        headers: { Cookie: userCookie }
    });
    assert.equal(expired.status, 401);
});

test("admin bootstrap role can access the admin API and dashboard route", async (t) => {
    const app = await createTestServer(t);
    const registration = await registerPortfolioUser(app.baseUrl);
    assert.equal(registration.status, 201);
    const portfolioCookie = sessionCookie(registration);

    const draftResponse = await fetch(`${app.baseUrl}/api/portfolio/draft`, {
        method: "PUT",
        headers: {
            "Content-Type": "application/json",
            Cookie: portfolioCookie
        },
        body: JSON.stringify({
            details: { personal: { title: "Designer" } },
            experiences: []
        })
    });
    assert.equal(draftResponse.status, 200);

    const publishResponse = await postJson(
        app.baseUrl,
        "/api/portfolio/publish",
        {},
        portfolioCookie
    );
    assert.equal(publishResponse.status, 200);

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
    const dashboardResult = await dashboard.json();
    assert.equal(dashboardResult.data.userCount, 2);
    assert.equal(dashboardResult.data.portfolioCount, 1);
    assert.equal(dashboardResult.data.publishedCount, 1);
    assert.deepEqual(
        dashboardResult.data.users.map(({ username, userType }) => ({ username, userType })),
        [
            { username: "test.admin", userType: "Admin" },
            { username: "test.user", userType: "User" }
        ]
    );
    assert.deepEqual(Object.keys(dashboardResult.data.users[0]).sort(), [
        "email",
        "fullName",
        "id",
        "isActive",
        "userType",
        "username"
    ]);

    const secondPage = await fetch(
        `${app.baseUrl}/api/admin/dashboard?page=2&pageSize=1`,
        { headers: { Cookie: cookie } }
    );
    const secondPageResult = await secondPage.json();
    assert.equal(secondPage.status, 200);
    assert.equal(secondPageResult.data.page, 2);
    assert.equal(secondPageResult.data.totalPages, 2);
    assert.equal(secondPageResult.data.users[0].username, "test.user");

    const invalidPageSize = await fetch(
        `${app.baseUrl}/api/admin/dashboard?pageSize=101`,
        { headers: { Cookie: cookie } }
    );
    assert.equal(invalidPageSize.status, 400);

    const dashboardPage = await fetch(`${app.baseUrl}/admin_dashboard.html`, {
        headers: { Cookie: cookie },
        redirect: "manual"
    });
    assert.equal(dashboardPage.status, 200);
});

test("admin can edit, deactivate, reactivate, and delete accounts", async (t) => {
    const app = await createTestServer(t);
    const registration = await registerPortfolioUser(app.baseUrl);
    const registrationResult = await registration.json();
    const userId = registrationResult.user.id;
    const userCookie = sessionCookie(registration);
    const secondRegistration = await registerPortfolioUser(app.baseUrl, {
        fullName: "Another User",
        username: "another.user",
        email: "another@example.com"
    });
    assert.equal(secondRegistration.status, 201);

    const credentials = await hashPassword("admin-password-long-123");
    const adminId = randomUUID();
    await app.database.users.insertOne({
        _id: adminId,
        full_name: "Test Administrator",
        username: "test.admin",
        email: "admin@example.com",
        role: "platform-admin",
        is_active: true,
        password_salt: credentials.salt,
        password_hash: credentials.hash,
        created_at: Date.now()
    });
    const login = await postJson(app.baseUrl, "/api/auth/login", {
        username: "test.admin",
        password: "admin-password-long-123"
    });
    assert.equal(login.status, 200);
    const adminCookie = sessionCookie(login);

    const edit = await fetch(`${app.baseUrl}/api/admin/users/${userId}`, {
        method: "PUT",
        headers: {
            "Content-Type": "application/json",
            Cookie: adminCookie
        },
        body: JSON.stringify({
            fullName: "Updated User",
            email: "UPDATED@EXAMPLE.COM",
            username: "changed.username",
            role: "platform-admin"
        })
    });
    assert.equal(edit.status, 200);
    const editResult = await edit.json();
    assert.equal(editResult.user.fullName, "Updated User");
    assert.equal(editResult.user.email, "updated@example.com");
    assert.equal(editResult.user.username, "test.user");
    assert.equal(editResult.user.userType, "User");

    const profileHistoryResponse = await fetch(
        `${app.baseUrl}/api/admin/users/${userId}/history`,
        { headers: { Cookie: adminCookie } }
    );
    assert.equal(profileHistoryResponse.status, 200);
    const profileHistory = await profileHistoryResponse.json();
    assert.equal(profileHistory.data.entries.length, 1);
    assert.equal(profileHistory.data.entries[0].action, "Profile updated");
    assert.equal(profileHistory.data.entries[0].adminUsername, "test.admin");
    assert.deepEqual(
        profileHistory.data.entries[0].changes.map(({ field }) => field),
        ["Full name", "Email"]
    );

    const duplicateEmail = await fetch(`${app.baseUrl}/api/admin/users/${userId}`, {
        method: "PUT",
        headers: {
            "Content-Type": "application/json",
            Cookie: adminCookie
        },
        body: JSON.stringify({
            fullName: "Updated User",
            email: "another@example.com"
        })
    });
    assert.equal(duplicateEmail.status, 409);

    const inactive = await fetch(`${app.baseUrl}/api/admin/users/${userId}/status`, {
        method: "PATCH",
        headers: {
            "Content-Type": "application/json",
            Cookie: adminCookie
        },
        body: JSON.stringify({ isActive: false })
    });
    assert.equal(inactive.status, 200);
    assert.equal((await inactive.json()).user.isActive, false);
    assert.equal(await app.database.sessions.countDocuments({ user_id: userId }), 0);

    const revokedSession = await fetch(`${app.baseUrl}/api/auth/me`, {
        headers: { Cookie: userCookie }
    });
    assert.equal(revokedSession.status, 401);
    const inactiveLogin = await postJson(app.baseUrl, "/api/auth/login", {
        email: "updated@example.com",
        password: "correct-horse-123"
    });
    assert.equal(inactiveLogin.status, 401);

    const active = await fetch(`${app.baseUrl}/api/admin/users/${userId}/status`, {
        method: "PATCH",
        headers: {
            "Content-Type": "application/json",
            Cookie: adminCookie
        },
        body: JSON.stringify({ isActive: true })
    });
    assert.equal(active.status, 200);
    assert.equal((await active.json()).user.isActive, true);

    const fullHistoryResponse = await fetch(
        `${app.baseUrl}/api/admin/users/${userId}/history`,
        { headers: { Cookie: adminCookie } }
    );
    assert.equal(fullHistoryResponse.status, 200);
    const fullHistory = await fullHistoryResponse.json();
    assert.equal(fullHistory.data.entries.length, 3);
    assert.ok(fullHistory.data.entries.some((entry) => (
        entry.action === "Account status changed"
        && entry.changes[0].oldValue === "Active"
        && entry.changes[0].newValue === "Inactive"
    )));

    const reactivatedLogin = await postJson(app.baseUrl, "/api/auth/login", {
        email: "updated@example.com",
        password: "correct-horse-123"
    });
    assert.equal(reactivatedLogin.status, 200);
    const reactivatedCookie = sessionCookie(reactivatedLogin);

    const selfDeactivation = await fetch(`${app.baseUrl}/api/admin/users/${adminId}/status`, {
        method: "PATCH",
        headers: {
            "Content-Type": "application/json",
            Cookie: adminCookie
        },
        body: JSON.stringify({ isActive: false })
    });
    assert.equal(selfDeactivation.status, 409);
    const selfDeletion = await fetch(`${app.baseUrl}/api/admin/users/${adminId}`, {
        method: "DELETE",
        headers: { Cookie: adminCookie }
    });
    assert.equal(selfDeletion.status, 409);

    const deletion = await fetch(`${app.baseUrl}/api/admin/users/${userId}`, {
        method: "DELETE",
        headers: { Cookie: adminCookie }
    });
    assert.equal(deletion.status, 200);
    assert.equal(await app.database.users.findOne({ _id: userId }), null);
    assert.equal(await app.database.sessions.countDocuments({ user_id: userId }), 0);
    assert.equal(await app.database.loginAttempts.findOne({ _id: "updated@example.com" }), null);

    const deletedSession = await fetch(`${app.baseUrl}/api/auth/me`, {
        headers: { Cookie: reactivatedCookie }
    });
    assert.equal(deletedSession.status, 401);
});
