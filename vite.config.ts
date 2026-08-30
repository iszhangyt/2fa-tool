import { defineConfig } from "vite";
import { browserServiceName } from "./src/shared/provider.ts";

const SERVICE_NAME_PLACEHOLDER = "__EDGE_SERVICE_NAME__";

export default defineConfig(({ mode }) => ({
  plugins: [
    {
      name: "inject-edge-service-name",
      transformIndexHtml(html) {
        return html.replaceAll(
          SERVICE_NAME_PLACEHOLDER,
          browserServiceName(mode)
        );
      }
    }
  ],
  server: {
    host: "0.0.0.0"
  },
  preview: {
    host: "0.0.0.0"
  }
}));
