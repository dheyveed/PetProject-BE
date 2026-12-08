const nodemailer = require("nodemailer");

// Configure lockout notifications separately so SMTP is optional for normal authentication.
function createMailer(smtpConfig) {
    const hasCredentials = Boolean(smtpConfig.user && smtpConfig.password);
    // Partial SMTP credentials are almost always a configuration mistake.
    if (Boolean(smtpConfig.user) !== Boolean(smtpConfig.password)) {
        throw new Error("Set both SMTP_USER and SMTP_PASSWORD, or leave both empty.");
    }

    // Some SMTP relays allow unauthenticated delivery, so credentials are optional as a pair.
    const configured = Boolean(smtpConfig.host && smtpConfig.from);
    const transporter = configured
        ? nodemailer.createTransport({
            host: smtpConfig.host,
            port: smtpConfig.port,
            secure: smtpConfig.secure,
            ...(hasCredentials
                ? {
                    auth: {
                        user: smtpConfig.user,
                        pass: smtpConfig.password
                    }
                }
                : {})
        })
        : null;

    return {
        configured,
        async sendLockoutNotification({ email, fullName, lockoutMinutes, lockedUntil }) {
            if (!transporter) {
                throw new Error("SMTP is not configured; lockout email was not sent.");
            }

            await transporter.sendMail({
                from: smtpConfig.from,
                to: email,
                subject: "Your PetProject account is temporarily locked",
                text: [
                    `Hello ${fullName},`,
                    "",
                    `Your account was locked after too many failed login attempts.`,
                    `You can try again in ${lockoutMinutes} minutes, after ${lockedUntil.toISOString()}.`,
                    "",
                    "If you did not make these attempts, consider changing your password."
                ].join("\n")
            });
        }
    };
}

module.exports = { createMailer };
