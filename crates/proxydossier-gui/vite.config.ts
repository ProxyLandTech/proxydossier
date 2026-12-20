import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";

// The page is served by Tauri from ../dist. Everything (scripts, styles, the Inter font) is
// bundled locally: the app loads nothing from the network.
export default defineConfig({
  plugins: [tailwindcss()],
  clearScreen: false,
  server: { port: 5173, strictPort: true, host: "127.0.0.1" },
  envPrefix: [],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    sourcemap: false,
    assetsInlineLimit: 0,
  },
});
