import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_HOST = '127.0.0.1';
const BACKEND_PORT = 5000;

function isPortOpen(host, port, timeoutMs = 500) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (open) => {
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
  });
}

function resolveBackendPython(backendDir) {
  const candidates =
    process.platform === 'win32'
      ? [
          path.join(backendDir, '.venv', 'Scripts', 'python.exe'),
          'python',
        ]
      : [
          path.join(backendDir, '.venv', 'bin', 'python'),
          'python3',
          'python',
        ];
  return candidates.find((candidate) => !path.isAbsolute(candidate) || fs.existsSync(candidate));
}

function autoStartFlaskBackend() {
  let backendProcess = null;

  return {
    name: 'auto-start-flask-backend',
    async configureServer(server) {
      const alreadyRunning = await isPortOpen(BACKEND_HOST, BACKEND_PORT);
      if (alreadyRunning) {
        return;
      }

      const backendDir = path.resolve(__dirname, '../backend');
      const appPath = path.join(backendDir, 'app.py');
      if (!fs.existsSync(appPath)) {
        return;
      }

      const pythonBin = resolveBackendPython(backendDir);
      console.log(`[vite] Backend not detected on ${BACKEND_HOST}:${BACKEND_PORT}; starting Flask backend...`);

      backendProcess = spawn(pythonBin, [appPath], {
        cwd: backendDir,
        stdio: 'inherit',
        windowsHide: true,
      });

      backendProcess.on('error', (err) => {
        console.error(`[vite] Failed to start Flask backend: ${err.message}`);
        backendProcess = null;
      });

      backendProcess.on('exit', (code) => {
        if (code !== null && code !== 0) {
          console.error(`[vite] Flask backend exited with code ${code}`);
        }
        backendProcess = null;
      });

      const stopBackend = () => {
        if (backendProcess && !backendProcess.killed) {
          backendProcess.kill();
          backendProcess = null;
        }
      };

      server.httpServer?.once('close', stopBackend);
      process.once('exit', stopBackend);
    },
  };
}

export default defineConfig({
  plugins: [react(), autoStartFlaskBackend()],
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          'react-vendor': ['react', 'react-dom', 'react-router-dom'],
          supabase: ['@supabase/supabase-js'],
          charts: ['recharts'],
          icons: ['lucide-react'],
        },
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: `http://${BACKEND_HOST}:${BACKEND_PORT}`,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('error', (_err, _req, res) => {
            if (!res || res.headersSent) {
              return;
            }
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                error: 'backend_unreachable',
                message: `Unable to reach the Flask backend at http://${BACKEND_HOST}:${BACKEND_PORT}. Start it with ".\\backend\\.venv\\Scripts\\python.exe backend\\app.py" and retry.`,
                status_code: 503,
              })
            );
          });
        },
      },
    },
  },
});
