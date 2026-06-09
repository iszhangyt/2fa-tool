import { resolve } from "node:path";
import { defineConfig, type Plugin } from "vite";

function twoFaRouteRewrite(): Plugin {
  return {
    name: "twofa-route-rewrite",
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (!req.url) {
          next();
          return;
        }

        const url = new URL(req.url, "http://localhost");
        const isTwoFaRoute =
          url.pathname === "/2fa" ||
          url.pathname === "/2fa/" ||
          (url.pathname.startsWith("/2fa/") &&
            !url.pathname.includes("."));

        if (isTwoFaRoute) {
          req.url = `/2fa/index.html${url.search}`;
        }

        next();
      });
    }
  };
}

export default defineConfig({
  plugins: [twoFaRouteRewrite()],
  server: {
    host: "0.0.0.0"
  },
  preview: {
    host: "0.0.0.0"
  },
  build: {
    rollupOptions: {
      input: {
        main: resolve(__dirname, "index.html"),
        twofa: resolve(__dirname, "2fa/index.html")
      }
    }
  }
});
