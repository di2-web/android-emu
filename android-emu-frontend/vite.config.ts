import { defineConfig } from 'vite';
import wasm from 'vite-plugin-wasm';

export default defineConfig({
  plugins: [wasm()],
  build: {
    target: 'esnext',
  },
  optimizeDeps: {
    esbuildOptions: {
      target: 'esnext'
    }
  },
  server: {
    fs: {
      // 1つ上の親ディレクトリを相対パスの文字列で直接指定
      allow: ['..']
    }
  }
});