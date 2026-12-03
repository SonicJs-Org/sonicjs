import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { resolve } from 'path'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const backendUrl = env['VITE_DEV_BACKEND']

  return {
    plugins: [tailwindcss(), react()],
    define: {
      // Stamp the build date so the footer can display it
      'import.meta.env.VITE_BUILD_DATE': JSON.stringify(new Date().toISOString()),
    },
    resolve: {
      alias: {
        '@sonicjs-cms/sdk': resolve(__dirname, '../../packages/sdk/src/index.ts'),
      },
    },
    server: {
      port: 5199,
      proxy: {
        // Proxy Payload API to avoid CORS in dev
        '/payload-api': {
          target: 'https://payload.sonicjs.com',
          changeOrigin: true,
          rewrite: (path) => path.replace(/^\/payload-api/, '/api'),
        },
        ...(backendUrl ? {
          '/api': { target: backendUrl, changeOrigin: true },
          '/v1':  { target: backendUrl, changeOrigin: true },
          '/health': { target: backendUrl, changeOrigin: true },
        } : {}),
      },
    },
  }
})
