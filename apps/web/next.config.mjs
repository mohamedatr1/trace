/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Production runs the traced standalone server (.next/standalone/server.js).
  output: "standalone",
};

export default nextConfig;
