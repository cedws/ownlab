import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Development against a local daemon:
//
//   OWNLAB_SOCKET=$XDG_RUNTIME_DIR/ownlab/ownlab.sock npm run dev
//
// proxies /api to the daemon's API socket (which needs no sign-in: whoever
// can open it is the host's user) and stubs the sign-in endpoints.
// Passkeys themselves only work on the real console.
const socket = process.env.OWNLAB_SOCKET;

function devAuth(): Plugin {
  return {
    name: "ownlab-dev-auth",
    configureServer(server) {
      server.middlewares.use("/auth", (req, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url?.startsWith("/state")) {
          res.end(JSON.stringify({ registered: true, signed_in: true, user: "dev@localhost" }));
        } else if (req.url?.startsWith("/passkeys")) {
          res.end("[]");
        } else {
          res.end(JSON.stringify({ ok: true }));
        }
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), ...(socket ? [devAuth()] : [])],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
  server: socket
    ? {
        proxy: {
          "/api": {
            target: { socketPath: socket } as unknown as string,
            ws: true,
            rewrite: (p) => p.replace(/^\/api/, ""),
          },
        },
      }
    : undefined,
});
