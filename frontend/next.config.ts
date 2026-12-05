import type { NextConfig } from "next";

/**
 * The browser always calls `/api/*` on its own origin, so there is exactly one client code path
 * for local and deployed. Who answers that path differs:
 *
 *   on Vercel : the rewrite in vercel.json sends it to the Python serverless function
 *   locally   : the rewrite below proxies it to the uvicorn process
 *
 * Without the local proxy, a same-origin fetch from `next start` would hit Next itself, which
 * serves no API routes. Point ARIADNE_API_PROXY somewhere else to develop against a remote engine.
 */
const API_PROXY = process.env.ARIADNE_API_PROXY ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  // Pin Turbopack's workspace root. Without it Next walks up, finds a stray package-lock.json in
  // the user's home directory and warns that it is resolving from outside the repository. Pinning
  // it makes module resolution deterministic. It does NOT fix the dev hydration failure recorded
  // in reports/limitations.md; that was tried and ruled out.
  turbopack: { root: __dirname },

  async rewrites() {
    if (process.env.VERCEL) return [];
    return [{ source: "/api/:path*", destination: `${API_PROXY}/api/:path*` }];
  },

  // Defence in depth: these also exist in vercel.json for the deployed edge, and locally they
  // make the console behave the same way a reviewer will see it in production.
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
