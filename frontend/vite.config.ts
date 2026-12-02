import { defineConfig } from "vite";
export default defineConfig({
  build: {
    assetsInlineLimit: 0,
    rollupOptions: { output: { manualChunks: { charts: ["chart.js/auto"] } } },
  },
  server: { host: "127.0.0.1", proxy: { "/api": { target: "http://127.0.0.1:8765", ws: true } } },
});
