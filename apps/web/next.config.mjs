/** @type {import('next').NextConfig} */
const isDev = process.env.NODE_ENV === "development";

// Public API base URL (browser). In dev default to the local API so HMR /
// fetches to http://localhost:8000 stay allowed; production only adds it
// when explicitly configured.
const apiUrl = process.env.NEXT_PUBLIC_API_URL || (isDev ? "http://localhost:8000" : "");
const connectSrc = ["'self'"];
if (apiUrl) {
  try {
    const origin = new URL(apiUrl).origin;
    if (origin && origin !== "null" && !connectSrc.includes(origin)) {
      connectSrc.push(origin);
    }
  } catch {
    // Ignore invalid URL; keep connect-src 'self'.
  }
}
if (isDev) {
  connectSrc.push("ws:", "wss:");
}

const contentSecurityPolicy = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  `connect-src ${connectSrc.join(" ")}`,
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join("; ");

const securityHeaders = [
  { key: "Content-Security-Policy", value: contentSecurityPolicy },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()" },
];

const nextConfig = {
  reactStrictMode: true,
  // Production runs the traced standalone server (.next/standalone/server.js).
  output: "standalone",
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};

export default nextConfig;
