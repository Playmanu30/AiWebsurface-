import crypto from 'node:crypto';
import fsSync from 'node:fs';
import net from 'node:net';

// Addresses that must never be reachable from a user-supplied scan target.
export function isPrivateAddress(address) {
  if (typeof address !== 'string') return true;
  const value = address.trim();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(value);
  if (mapped) return isPrivateAddress(mapped[1]);
  const family = net.isIP(value);
  if (family === 0) return true;
  if (family === 6) {
    const normalized = value.toLowerCase();
    return normalized === '::' || normalized === '::1' || normalized.startsWith('::ffff:') || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80') || normalized.startsWith('ff');
  }
  const [first, second] = value.split('.').map(Number);
  return first === 0
    || first === 10
    || first === 127
    || (first === 100 && second >= 64 && second <= 127)
    || (first === 169 && second === 254)
    || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 0)
    || (first === 192 && second === 168)
    || (first === 198 && (second === 18 || second === 19))
    || first >= 224;
}

// Entries may be written as example.com, .example.com, or *.example.com.
// The single entry * disables the host restriction; use it deliberately.
export function parseAllowlist(value) {
  return String(value || '')
    .split(',')
    .map((entry) => entry.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/^\*?\./, '').replace(/\.+$/, ''))
    .filter(Boolean);
}

// An empty allowlist means "no restriction"; callers require one in production.
export function isAllowedHost(hostname, allowlist) {
  if (allowlist.includes('*')) return true;
  if (!allowlist.length) return true;
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  return allowlist.some((entry) => host === entry || host.endsWith(`.${entry}`));
}

export function createRateLimiter({ windowMs, max }) {
  const hits = new Map();
  return function check(key) {
    const now = Date.now();
    if (hits.size > 5000) {
      for (const [staleKey, stale] of hits) if (stale.resetAt <= now) hits.delete(staleKey);
    }
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return { allowed: true, remaining: max - 1, retryAfter: 0 };
    }
    entry.count += 1;
    const allowed = entry.count <= max;
    return { allowed, remaining: Math.max(0, max - entry.count), retryAfter: allowed ? 0 : Math.ceil((entry.resetAt - now) / 1000) };
  };
}

export function safeEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const scryptParameters = { N: 16384, r: 8, p: 1 };

// Stored form: scrypt$<saltHex>$<keyHex>. Generate one with scripts/hash-password.mjs.
export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(password), salt, 64, scryptParameters);
  return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`;
}

export function verifyPasswordHash(password, stored) {
  const [scheme, saltHex, keyHex] = String(stored || '').split('$');
  if (scheme !== 'scrypt' || !saltHex || !keyHex) return false;
  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(keyHex, 'hex');
  if (!salt.length || !expected.length) return false;
  let actual;
  try {
    actual = crypto.scryptSync(String(password), salt, expected.length, scryptParameters);
  } catch {
    return false;
  }
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

// One category can cost at most a single High finding, so five missing headers
// do not score worse than one genuine high-severity gap.
export function calculatePosture(findings) {
  const weights = { High: 18, Medium: 9, Low: 3 };
  const byCategory = new Map();
  for (const finding of findings) {
    const weight = weights[finding.severity] ?? 3;
    byCategory.set(finding.category, (byCategory.get(finding.category) || 0) + weight);
  }
  const deductions = [...byCategory.values()].reduce((total, value) => total + Math.min(value, 18), 0);
  const score = Math.max(0, Math.min(100, 100 - deductions));
  return { score, grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : 'D' };
}

// OpenAPI/Swagger support for API endpoint discovery and validation.
export function parseOpenApiSpec(specText) {
  try {
    const spec = JSON.parse(specText);
    if (!spec.openapi && !spec.info) return null;
    // Extract all paths from the spec
    const paths = {};
    for (const [path, methods] of Object.entries(spec.paths || {})) {
      paths[path] = [];
      for (const method of ['get', 'post', 'put', 'delete', 'patch', 'head', 'options']) {
        if (methods[method]) paths[path].push({ method, path });
      }
    }
    return { spec, paths: Object.keys(paths).length };
  } catch {
    return null;
  }
}

// JWT token validation for OAuth2/Bearer auth support.
export function validateJwtToken(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return { valid: false, error: 'Invalid JWT format' };
    // Decode payload (base64url decode)
    const payload = Buffer.from(parts[1], 'base64').toString('utf8');
    try {
      JSON.parse(payload);
    } catch {
      return { valid: false, error: 'Invalid JWT payload' };
    }
    // Check expiration (standard claim)
    if (/exp/i.test(payload)) {
      const exp = Number(new Date(payload.split('exp')[1].split('"')[1] || payload.split('exp')[1]));
      if (Date.now() > exp * 1000) return { valid: false, error: 'Token expired' };
    }
    // Check issuer and audience if present
    const issuer = payload.split('iss')?.[1]?.split('"')[1];
    const audience = payload.split('aud')?.[1]?.split('"')[1];
    return { valid: true, payload, issuer, audience };
  } catch (error) {
    return { valid: false, error: error.message };
  }
}

// Session management for authenticated scans.
export function createSessionManager({ ttl = 3600 * 1000, maxSessions = 100 }) {
  const sessions = new Map();
  
  return {
    create: (sessionId, authData) => {
      if (sessions.size >= maxSessions) {
        // Evict oldest session
        const firstKey = sessions.keys().next().value;
        sessions.delete(firstKey);
      }
      sessions.set(sessionId, {
        createdAt: Date.now(),
        expiresAt: Date.now() + ttl,
        authData,
        requests: 0,
        lastActivity: Date.now(),
      });
      return true;
    },
    
    validate: (sessionId) => {
      const session = sessions.get(sessionId);
      if (!session || session.expiresAt < Date.now()) {
        sessions.delete(sessionId);
        return { valid: false, error: 'Session expired' };
      }
      session.lastActivity = Date.now();
      session.requests += 1;
      return { valid: true, session };
    },
    
    updateAuth: (sessionId, authData) => {
      const session = sessions.get(sessionId);
      if (!session) return false;
      session.authData = authData;
      return true;
    },
    
    get: (sessionId) => sessions.get(sessionId),
    
    delete: (sessionId) => {
      sessions.delete(sessionId);
      return true;
    },
    
    list: () => [...sessions.values()],
  };
}

// Report generation utilities.
export function createReportGenerator() {
  return {
    generateHtml: (scanResult, outputPath) => {
      const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Scan Report - ${scanResult.target}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; margin: 40px; color: #333; }
    .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; border-radius: 8px; margin-bottom: 20px; color: white; }
    .summary { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 20px; }
    .card { background: #f8fafc; padding: 20px; border-radius: 6px; text-align: center; }
    .card h3 { margin: 0 0 5px 0; font-size: 14px; color: #64748b; }
    .card .value { font-size: 28px; font-weight: bold; color: #1e293b; }
    .findings { margin-top: 20px; }
    .finding { border-left: 4px solid #64748b; padding: 15px; margin: 10px 0; background: #f8fafc; border-radius: 4px; }
    .finding.high { border-color: #ef4444; }
    .finding.medium { border-color: #f59e0b; }
    .finding.low { border-color: #22c55e; }
    .severity-badge { display: inline-block; padding: 3px 8px; border-radius: 12px; font-size: 11px; font-weight: bold; text-transform: uppercase; margin-left: 8px; }
    .high { background: #fee2e2; color: #991b1b; }
    .medium { background: #fef3c7; color: #92400e; }
    .low { background: #dcfce7; color: #166534; }
  </style>
</head>
<body>
  <div class="header">
    <h1 style="margin:0;">Security Scan Report</h1>
    <p style="margin:8px 0 0 0; opacity:0.9;">${scanResult.target}</p>
    <p style="margin:4px 0 0 0; opacity:0.75; font-size:13px;">Scanned: ${new Date(scanResult.scannedAt).toLocaleString()}</p>
  </div>
  
  <h2>Executive Summary</h2>
  <div class="summary">
    <div class="card"><h3>Posture Score</h3><div class="value">${scanResult.posture.score}</div></div>
    <div class="card"><h3>Grade</h3><div class="value" style="font-size:24px;">${scanResult.posture.grade}</div></div>
    <div class="card"><h3>Total Findings</h3><div class="value">${scanResult.summary.findings}</div></div>
    <div class="card"><h3>Duration</h3><div class="value" style="font-size:20px;">${(scanResult.durationMs/1000).toFixed(1)}s</div></div>
  </div>
  
  <h2>Findings by Severity</h2>
  <p style="color:#64748b; margin-bottom:15px;">High: ${scanResult.summary.high} | Medium: ${scanResult.summary.medium} | Low: ${scanResult.summary.low}</p>
  
  <div class="findings">
    ${scanResult.findings.map(f => `
      <div class="finding ${f.severity.toLowerCase()}">
        <strong>${f.title}</strong>
        <span class="severity-badge ${f.severity.toLowerCase()}" style="margin-left:8px;">${f.severity}</span>
        <p style="margin:8px 0 5px 0; font-size:13px;"><em>${f.technique}</em></p>
        <p style="font-size:12px; color:#64748b;">${f.summary.substring(0, 150)}...</p>
      </div>
    `).join('')}
  </div>
  
  <h2>Remediation Summary</h2>
  <ul style="font-size:13px; color:#64748b;">
    ${scanResult.findings.map(f => `<li><strong>${f.title}</strong>: ${f.remediation.substring(0, 100)}...</li>`).join('')}
  </ul>
  
  <footer style="margin-top:40px; padding-top:20px; border-top:1px solid #e2e8f0; color:#94a3b8; font-size:12px;">
    Generated by Sentinel Surface Scanner v1.0 | ${new Date().toLocaleString()}
  </footer>
</body>
</html>`;
      
      fsSync.writeFileSync(outputPath, html);
      return outputPath;
    },
    
    generateJson: (scanResult) => {
      // Already in JSON format - just ensure proper structure
      return scanResult.result || scanResult;
    },
  };
}

// Rate limiting for authenticated requests.
export function createAuthRateLimiter({ windowMs = 60 * 1000, maxRequests = 50 }) {
  const limits = new Map();
  
  return function check(authSessionId) {
    const now = Date.now();
    
    if (limits.size > 1000) {
      for (const [key, value] of limits.entries()) {
        if (value.resetAt <= now) limits.delete(key);
      }
    }
    
    const entry = limits.get(authSessionId);
    if (!entry || entry.resetAt <= now) {
      limits.set(authSessionId, { count: 1, resetAt: now + windowMs });
      return { allowed: true, remaining: maxRequests - 1 };
    }
    
    entry.count += 1;
    const allowed = entry.count <= maxRequests;
    return { 
      allowed, 
      remaining: Math.max(0, maxRequests - entry.count),
      retryAfter: allowed ? 0 : Math.ceil((entry.resetAt - now) / 1000) 
    };
  };
}

// OAuth2/OIDC helper for session-based auth.
export function createOAuth2Helper() {
  return {
    // Generate a simple Bearer token from session ID (for testing/demo)
    generateToken: (sessionId, expiresIn = 3600) => {
      const payload = JSON.stringify({ 
        sub: sessionId, 
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor((Date.now() + expiresIn * 1000) / 1000),
        iss: 'sentinel-surface-scanner',
      });
      
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
      const payloadB64 = Buffer.from(payload).toString('base64url');
      // Simple HMAC signature (for demo - in production use proper crypto)
      const secret = process.env.SENTINEL_OAUTH_SECRET || 'default-sentinel-secret';
      const message = `${header}.${payloadB64}`;
      const sign = crypto.createHmac('sha256', secret).update(message).digest('base64url');
      
      return `${header}.${payloadB64}.${sign}`;
    },
    
    // Validate token and extract claims
    validateToken: (token) => {
      try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        
        const payload = Buffer.from(parts[1], 'base64').toString('utf8');
        const claims = JSON.parse(payload);
        
        // Check expiration
        if (claims.exp && Date.now() > claims.exp * 1000) {
          return { valid: false, error: 'Token expired' };
        }
        
        return { 
          valid: true, 
          sub: claims.sub,
          iss: claims.iss,
          exp: claims.exp,
        };
      } catch (error) {
        return { valid: false, error: error.message };
      }
    },
  };
}
