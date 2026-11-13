// Self-check: the Technologies panel appends " — version X detected" only when the banner exposes one.
const cases = ['DMS/2', 'Apache/2.4.41 (Ubuntu)', 'cloudflare'];
for (const header of cases) {
  const m = header.match(/([a-z][a-z0-9._-]*)\/(\d+(?:\.\d+){0,3})/i);
  const version = m ? m[2] : null;
  const note = version ? ` — version ${version} detected` : '';
  console.log(`${header} => "Server header: ${header}${note}"`);
}
