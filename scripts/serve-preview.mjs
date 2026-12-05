// Serves the local UI preview (static/ui/preview-build) at http://127.0.0.1:8765
// Views: ?view=issue&item=jira:SUP-12 | ?view=issue&item=jira:VEND-4 | ?view=page&item=confluence:65601 | ?view=admin
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../static/ui/preview-build');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
createServer(async (req, res) => {
  const file = path.join(dir, path.normalize(new URL(req.url, 'http://x').pathname).replace(/^\/+$/, '/index.html'));
  if (!file.startsWith(dir)) { res.writeHead(403).end(); return; }
  try {
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' }).end(await readFile(file));
  } catch { res.writeHead(404).end('not found'); }
}).listen(8765, '127.0.0.1', () => console.log('Preview: http://127.0.0.1:8765/?view=issue&item=jira:SUP-12  (also view=page&item=confluence:65601, view=admin)'));
