import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(scriptDirectory, '../..');
const docsDirectory = path.join(repositoryRoot, 'tmp', 'document-exports');
const svgPath = path.join(docsDirectory, 'Secure-Transmission-Master-Architecture.svg');
const pngPath = path.join(docsDirectory, 'Secure-Transmission-Master-Architecture.png');
const pdfPath = path.join(docsDirectory, 'Secure-Transmission-Master-Architecture.pdf');

const chromeCandidates = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
];

function executableExists(candidate) {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

const browserExecutable = chromeCandidates.find(executableExists);
if (!browserExecutable) {
  throw new Error('Chrome or Edge is required to render the architecture artifacts');
}

const svgSource = readFileSync(svgPath, 'utf8')
  .replace(/^<\?xml[^>]*>\s*/u, '');

const screenHtml = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    html, body { margin: 0; width: 100%; height: 100%; overflow: hidden; background: #F3F6FA; }
    svg { display: block; width: 100vw; height: 100vh; }
  </style>
</head>
<body>${svgSource}</body>
</html>`;
const grayscaleHtml = screenHtml.replace(
  'svg { display: block;',
  'svg { filter: grayscale(1); display: block;',
);

const printHtml = `<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    @page { size: A3 landscape; margin: 0; }
    html, body { margin: 0; padding: 0; background: white; }
    .page {
      width: 16.5354330709in;
      height: 11.6929133858in;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
      background: white;
    }
    svg {
      display: block;
      width: 16.5354330709in;
      height: 9.3011811024in;
    }
  </style>
</head>
<body><div class="page">${svgSource}</div></body>
</html>`;

const renderDirectory = mkdtempSync(
  path.join(os.tmpdir(), 'secure-transmission-master-architecture-'),
);
const screenHtmlPath = path.join(renderDirectory, 'screen.html');
const printHtmlPath = path.join(renderDirectory, 'print.html');
const grayscaleHtmlPath = path.join(renderDirectory, 'grayscale.html');
const grayscalePngPath = path.join(renderDirectory, 'grayscale-review.png');
writeFileSync(screenHtmlPath, screenHtml);
writeFileSync(printHtmlPath, printHtml);
writeFileSync(grayscaleHtmlPath, grayscaleHtml);

const commonArguments = [
  '--headless=new',
  '--disable-gpu',
  '--hide-scrollbars',
  '--no-first-run',
  '--no-default-browser-check',
  '--disable-extensions',
  '--disable-background-networking',
  '--disable-component-update',
];

function runBrowser(label, arguments_) {
  const result = spawnSync(browserExecutable, arguments_, {
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
  if (result.error) throw new Error(`${label} renderer failed: ${result.error.message}`);
  if (result.status !== 0) {
    const diagnostics = `${result.stderr ?? ''}\n${result.stdout ?? ''}`.trim();
    throw new Error(`${label} renderer exited with ${result.status}: ${diagnostics}`);
  }
}

function assertPng(buffer) {
  const signature = buffer.subarray(0, 8).toString('hex');
  if (signature !== '89504e470d0a1a0a') throw new Error('Rendered PNG signature is invalid');
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  if (width !== 3840 || height !== 2160) {
    throw new Error(`Rendered PNG is ${width}x${height}; expected 3840x2160`);
  }
  return { width, height };
}

function assertPdf(buffer) {
  if (!buffer.subarray(0, 5).equals(Buffer.from('%PDF-'))) {
    throw new Error('Rendered PDF signature is invalid');
  }
  const source = buffer.toString('latin1');
  const mediaBox = source.match(/\/MediaBox\s*\[\s*0\s+0\s+([\d.]+)\s+([\d.]+)\s*\]/u);
  if (!mediaBox) throw new Error('Rendered PDF MediaBox was not found');
  const width = Number(mediaBox[1]);
  const height = Number(mediaBox[2]);
  if (Math.abs(width - 1190.55) > 2 || Math.abs(height - 841.89) > 2) {
    throw new Error(`Rendered PDF MediaBox is ${width}x${height}pt; expected A3 landscape`);
  }
  const pages = source.match(/\/Type\s*\/Page\b/gu)?.length ?? 0;
  if (pages !== 1) throw new Error(`Rendered PDF has ${pages} pages; expected exactly 1`);
  return { width, height, pages };
}

runBrowser('PNG', [
  ...commonArguments,
  `--user-data-dir=${path.join(renderDirectory, 'screen-profile')}`,
  '--window-size=3840,2160',
  `--screenshot=${pngPath}`,
  pathToFileURL(screenHtmlPath).href,
]);

runBrowser('PDF', [
  ...commonArguments,
  `--user-data-dir=${path.join(renderDirectory, 'print-profile')}`,
  '--no-pdf-header-footer',
  `--print-to-pdf=${pdfPath}`,
  pathToFileURL(printHtmlPath).href,
]);

const pngInfo = assertPng(readFileSync(pngPath));
const pdfInfo = assertPdf(readFileSync(pdfPath));

if (process.argv.includes('--grayscale-review')) {
  runBrowser('grayscale PNG', [
    ...commonArguments,
    `--user-data-dir=${path.join(renderDirectory, 'grayscale-profile')}`,
    '--window-size=3840,2160',
    `--screenshot=${grayscalePngPath}`,
    pathToFileURL(grayscaleHtmlPath).href,
  ]);
  assertPng(readFileSync(grayscalePngPath));
  console.log(`Wrote temporary grayscale review image: ${grayscalePngPath}`);
}

console.log(`Wrote ${path.relative(repositoryRoot, pngPath)} (${pngInfo.width}x${pngInfo.height})`);
console.log(
  `Wrote ${path.relative(repositoryRoot, pdfPath)} ` +
  `(A3 landscape ${pdfInfo.width.toFixed(2)}x${pdfInfo.height.toFixed(2)}pt, ${pdfInfo.pages} page)`,
);
