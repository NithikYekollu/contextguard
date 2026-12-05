// Bundles the Custom UI with esbuild. `--preview` swaps @forge/bridge for a mock so the
// exact same UI can be rendered in a normal browser (used for screenshots and local QA).
import { build } from '../static/ui/node_modules/esbuild/lib/main.js';
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ui = path.join(root, 'static/ui');
const preview = process.argv.includes('--preview');
const out = path.join(ui, preview ? 'preview-build' : 'build');
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const mockPlugin = {
  name: 'mock-bridge',
  setup(b) {
    b.onResolve({ filter: /^@forge\/bridge$/ }, () => ({ path: path.join(ui, 'src/mock-bridge.js') }));
  }
};

await build({
  entryPoints: [path.join(ui, 'src/index.jsx')],
  bundle: true,
  minify: !preview,
  sourcemap: false,
  format: 'iife',
  target: ['es2020'],
  outfile: path.join(out, 'index.js'),
  loader: { '.js': 'jsx', '.jsx': 'jsx' },
  jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' },
  nodePaths: [path.join(ui, 'node_modules')],
  plugins: preview ? [mockPlugin] : [],
  logLevel: 'info'
});
cpSync(path.join(ui, 'src/index.html'), path.join(out, 'index.html'));
cpSync(path.join(ui, 'src/icon.svg'), path.join(out, 'icon.svg'));
console.log(`UI built -> ${path.relative(root, out)}`);
