const BaseScanner = require('./base-scanner');
const { SEVERITY } = require('../config/constants');

const API_CANDIDATES = [
  '/openapi.json',
  '/swagger.json',
  '/api/openapi.json',
  '/api/swagger.json',
  '/api/v1',
  '/api/health',
  '/health',
  '/graphql'
];

class ApiSecurityScanner extends BaseScanner {
  async run() {
    const origin = this.originForHttp('https').replace(/\/$/, '');
    this.log('INFO', `Discovering API endpoints at ${origin}`);
    let discovered = 0;

    for (let index = 0; index < API_CANDIDATES.length; index += 1) {
      this.assertNotStopped();
      const path = API_CANDIDATES[index];
      const url = `${origin}${path}`;
      try {
        const response = await this.fetchWithTimeout(url, { method: 'GET' });
        if ([200, 401, 403].includes(response.status)) {
          discovered += 1;
          this.inspectApiResponse(url, response);
          if (path.includes('swagger') || path.includes('openapi')) {
            await this.inspectOpenApi(url, response);
          }
        }
      } catch (error) {
        this.log('DEBUG', `API candidate failed ${path}: ${error.message}`);
      }
      this.progress(Math.round(((index + 1) / API_CANDIDATES.length) * 100), 'API discovery');
    }

    if (!discovered) {
      this.emitFinding({
        type: 'api_surface',
        severity: SEVERITY.INFO,
        title: 'No common API entry points discovered',
        description: 'The scanner did not identify common API documentation or health endpoints.',
        evidence: `Checked ${API_CANDIDATES.length} common API paths at ${origin}.`,
        remediation: 'No action required. If APIs exist under custom paths, add them to a custom scan profile.'
      });
    }
    return this.findings;
  }

  inspectApiResponse(url, response) {
    const cors = response.headers.get('access-control-allow-origin');
    if (cors === '*') {
      this.emitFinding({
        type: 'api_cors_wildcard',
        severity: SEVERITY.MEDIUM,
        title: 'API endpoint allows wildcard CORS',
        description: 'An API response permits requests from any origin.',
        evidence: `${url} returned Access-Control-Allow-Origin: *`,
        remediation: 'Restrict CORS to trusted front-end origins and methods needed by the application.'
      });
    }

    if (!response.headers.has('ratelimit-limit') && !response.headers.has('x-ratelimit-limit')) {
      this.emitFinding({
        type: 'api_rate_limit_unknown',
        severity: SEVERITY.LOW,
        title: 'API rate limiting headers not observed',
        description: 'The endpoint did not expose common rate limit headers. This does not prove rate limiting is absent.',
        evidence: `${url} returned HTTP ${response.status} without common rate-limit headers.`,
        remediation: 'Enforce server-side rate limits for authentication, write, and high-cost endpoints.',
        confidence: 'low'
      });
    }
  }

  async inspectOpenApi(url, response) {
    try {
      const spec = await response.json();
      const paths = Object.keys(spec.paths || {});
      const unauthenticated = [];
      for (const apiPath of paths) {
        const operations = Object.values(spec.paths[apiPath] || {});
        const hasSecurity = operations.some((operation) => operation.security || spec.security);
        if (!hasSecurity) unauthenticated.push(apiPath);
      }
      if (unauthenticated.length) {
        this.emitFinding({
          type: 'api_auth_missing_in_spec',
          severity: SEVERITY.MEDIUM,
          title: 'OpenAPI spec lists operations without security requirements',
          description: 'Some documented API operations do not declare authentication or authorization requirements.',
          evidence: unauthenticated.slice(0, 12).join('\n'),
          remediation: 'Define explicit security schemes in OpenAPI and validate server-side authorization on every object access.'
        });
      }
      if (paths.some((p) => /\{(id|userId|accountId|tenantId)\}/i.test(p))) {
        this.emitFinding({
          type: 'idor_review',
          severity: SEVERITY.MEDIUM,
          title: 'Object identifier routes require authorization review',
          description: 'The OpenAPI spec exposes object identifier routes that commonly require BOLA/IDOR controls.',
          evidence: paths.filter((p) => /\{(id|userId|accountId|tenantId)\}/i.test(p)).slice(0, 12).join('\n'),
          remediation: 'Verify each route checks object ownership or tenant membership server-side.',
          confidence: 'medium'
        });
      }
    } catch (error) {
      this.log('DEBUG', `Could not parse API spec ${url}: ${error.message}`);
    }
  }
}

module.exports = ApiSecurityScanner;
