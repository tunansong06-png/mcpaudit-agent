import * as Sentry from "@sentry/node";

const dsn = process.env.SENTRY_DSN;
const release = process.env.SENTRY_RELEASE || "mcpaudit-agent@2.0.0-fixed";

if (!dsn) {
  console.warn("[instrument] SENTRY_DSN not set — running without remote Sentry export.");
} else {
  Sentry.init({
    dsn,
    release,
    environment: process.env.SENTRY_ENVIRONMENT || "production",
    tracesSampleRate: 1.0,
    sendDefaultPii: true,
    enableLogs: true
  });
}

export { Sentry };
