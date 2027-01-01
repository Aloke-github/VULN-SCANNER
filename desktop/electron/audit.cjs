const http = require('node:http');
const https = require('node:https');

function normalizeUrl(raw) {
  if (typeof raw !== 'string' || raw.trim().length > 2048) throw new Error('Enter a valid HTTP or HTTPS URL.');
  let u;
  try { u = new URL(raw.trim()); } catch { throw new Error('Include http:// or https:// before the address.'); }
  if (!['http:', 'https:'].includes(u.protocol) || !u.hostname || u.username || u.password || u.hash || u.search) {
    throw new Error('Use an HTTP(S) URL without credentials, query parameters or fragments.');
  }
  return u.href;
}

function requestHeaders(url, signal) {
  return new Promise((resolve, reject) => {
    let req;
    const timeout = setTimeout(() => req?.destroy(new Error('Request timed out after 12 seconds.')), 12000);
    const clean = () => clearTimeout(timeout);
    const lib = url.startsWith('https:') ? https : http;
    req = lib.request(url, {
      method: 'GET', signal, agent: false, headers: {
        'User-Agent': 'RASK/0.1 Authorized-Read-Only-Audit',
        'Accept': 'text/html,application/json;q=0.9,*/*;q=0.1'
      }
    }, res => {
      const cert = typeof res.socket.getPeerCertificate === 'function' ? res.socket.getPeerCertificate() : null;
      const result = { status: res.statusCode, headers: res.headers, expires: cert?.valid_to ?? null };
      // Do not retain response bodies, cookies, personal data or redirect destinations.
      clean(); resolve(result); res.destroy();
    });
    req.on('error', e => { clean(); reject(e); });
    req.end();
  });
}

function evaluate(url, response) {
  const { status, headers, expires } = response;
  const observations = ['HTTP status ' + status];
  const findings = [];
  const checks = [];
  const add = (key, title, severity, evidence, remediation) => findings.push({ key, title, severity, evidence, remediation });
  if (status < 200 || status >= 300) {
    observations.push(status >= 300 && status < 400 ? 'Redirect received. It was not followed.' : 'Response was not successful. Header policy assessment skipped.');
    return { status: 'limited', observations, findings, checks };
  }
  const check = (label, applicable, pass) => checks.push({ label, outcome: !applicable ? 'Not applicable' : pass ? 'Pass' : 'Review' });
  const secure = url.startsWith('https:');
  const html = /\btext\/html\b/i.test(String(headers['content-type'] || ''));
  check('HTTPS transport', true, secure);
  if (!secure) add('transport', 'Unencrypted HTTP transport', 'Medium', 'The requested page was served over HTTP.', 'Use HTTPS for production endpoints carrying private data. Local labs may intentionally use HTTP.');
  const csp = String(headers['content-security-policy'] || '');
  check('Content Security Policy', html, !!csp);
  if (html && !csp) add('csp', 'Content Security Policy not observed', 'Low', 'No Content-Security-Policy response header was observed on this HTML page.', 'Consider a tested, restrictive CSP appropriate to the application.');
  const framing = Boolean(headers['x-frame-options'] || /(?:^|;)\s*frame-ancestors\s/i.test(csp));
  check('Frame embedding policy', html, framing);
  if (html && !framing) add('frame', 'Frame embedding policy not observed', 'Low', 'No X-Frame-Options or CSP frame-ancestors directive observed.', 'Restrict framing if the page includes sensitive or interactive operations.');
  const hsts = String(headers['strict-transport-security'] || '');
  check('Strict Transport Security', secure, !!hsts);
  if (secure && !hsts) add('hsts', 'HSTS header not observed', 'Low', 'No Strict-Transport-Security response header observed.', 'Review HTTPS deployment readiness and configure HSTS where appropriate.');
  const nosniff = String(headers['x-content-type-options'] || '').toLowerCase().trim() === 'nosniff';
  check('MIME sniffing protection', true, nosniff);
  if (!nosniff) add('nosniff', 'MIME sniffing protection not observed', 'Info', 'X-Content-Type-Options: nosniff was not observed.', 'Serve correct content types and consider the nosniff response header.');
  if (expires) {
    const days = Math.floor((Date.parse(expires) - Date.now()) / 86400000);
    if (Number.isFinite(days)) {
      check('Certificate expiry', true, days > 30);
      observations.push('TLS certificate expires in ' + days + ' days.');
      if (days <= 30) add('expiry', 'TLS certificate nearing expiry', 'Medium', 'Certificate expiration is within 30 days.', 'Confirm renewal and monitor certificate expiration.');
    }
  }
  observations.push('One GET request; no redirects, crawling, login, payload injection, or response body collection.');
  return { status:'completed', findings, observations, checks };
}

async function audit(url, { signal, progress = () => {} } = {}) {
  url = normalizeUrl(url);
  progress('Requesting the scoped URL');
  const response = await requestHeaders(url, signal);
  if (signal?.aborted) throw new Error('Cancelled');
  progress('Reviewing response headers');
  return evaluate(url, response);
}

module.exports = {normalizeUrl, evaluate, audit};
