import axios from 'axios';
import * as cheerio from 'cheerio';
import { IStorage } from '../storage';
import { ENHANCED_PAYLOADS, TECHNOLOGY_DETECTION_PAYLOADS, ENHANCED_VULNERABILITY_CHECKS } from './enhancedPayloads';

interface ScanProgress {
  progress: number;
  completed: number;
  total: number;
  currentTest: string;
  timeElapsed: number;
  estimatedTimeRemaining: number;
  vulnerabilitiesFound: number;
  technologiesDetected: string[];
}

export class EnhancedVulnerabilityScanner {
  private storage: IStorage;
  private broadcastToScan: (scanId: string, data: any) => void;
  private startTime: number = 0;
  private userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36';

  constructor(storage: IStorage, broadcastToScan: (scanId: string, data: any) => void) {
    this.storage = storage;
    this.broadcastToScan = broadcastToScan;
  }

  async startScan(scanId: string, targetUrl: string, config: any) {
    this.startTime = Date.now();
    
    try {
      await this.storage.updateScanStatus(scanId, 'running', 0);
      await this.log(scanId, 'info', `🚀 Starting comprehensive vulnerability scan for ${targetUrl}`);
      await this.log(scanId, 'info', `📊 Scan configuration: ${JSON.stringify(config)}`);

      // Phase 1: Technology Detection
      await this.log(scanId, 'info', '🔍 Phase 1: Technology Detection & Fingerprinting');
      const technologies = await this.detectTechnologies(scanId, targetUrl);
      
      // Phase 2: Comprehensive Endpoint Discovery
      await this.log(scanId, 'info', '🕷️ Phase 2: Comprehensive Endpoint & Parameter Discovery');
      const discoveredAssets = await this.comprehensiveDiscovery(scanId, targetUrl);
      
      // Phase 3: Vulnerability Testing
      await this.log(scanId, 'info', '🛡️ Phase 3: Vulnerability Testing with Enhanced Payloads');
      const allTargets = this.generateTestTargets(discoveredAssets);
      
      let completedTests = 0;
      const vulnerabilityTypes = Object.keys(ENHANCED_VULNERABILITY_CHECKS);
      const totalTests = allTargets.length * vulnerabilityTypes.length;
      
      await this.log(scanId, 'info', `📈 Total test combinations: ${totalTests} (${allTargets.length} targets × ${vulnerabilityTypes.length} vulnerability types)`);

      for (const target of allTargets) {
        for (const vulnType of vulnerabilityTypes) {
          try {
            await this.testVulnerabilityType(scanId, targetUrl, target, vulnType);
            completedTests++;
            
            const timeElapsed = (Date.now() - this.startTime) / 1000;
            const progress = Math.round((completedTests / totalTests) * 100);
            const avgTimePerTest = timeElapsed / completedTests;
            const remainingTests = totalTests - completedTests;
            const estimatedTimeRemaining = Math.round(avgTimePerTest * remainingTests);
            
            const vulnerabilitiesFound = await this.getVulnerabilityCount(scanId);
            
            const progressData: ScanProgress = {
              progress,
              completed: completedTests,
              total: totalTests,
              currentTest: `${vulnType.toUpperCase()} → ${target.url} (${target.type})`,
              timeElapsed: Math.round(timeElapsed),
              estimatedTimeRemaining,
              vulnerabilitiesFound,
              technologiesDetected: technologies
            };
            
            await this.storage.updateScanStatus(scanId, 'running', progress);
            this.broadcastToScan(scanId, {
              type: 'progress',
              ...progressData
            });

            // Rate limiting based on scan speed
            const delayMs = config.rate === 'fast' ? 100 : config.rate === 'normal' ? 250 : 500;
            await this.sleep(delayMs);
            
          } catch (error) {
            await this.log(scanId, 'error', `❌ Error testing ${vulnType} on ${target.url}: ${error}`);
          }
        }
      }

      // Phase 4: Final Report Generation
      await this.log(scanId, 'info', '📋 Phase 4: Generating Comprehensive Report');
      const finalVulnCount = await this.getVulnerabilityCount(scanId);
      const totalTime = Math.round((Date.now() - this.startTime) / 1000);
      
      await this.storage.updateScanCompletion(scanId);
      await this.log(scanId, 'info', `✅ Scan completed successfully!`);
      await this.log(scanId, 'info', `📊 Final Results: ${finalVulnCount} vulnerabilities found in ${totalTime} seconds`);
      await this.log(scanId, 'info', `🔧 Technologies detected: ${technologies.join(', ') || 'None'}`);
      
      this.broadcastToScan(scanId, {
        type: 'completed',
        progress: 100,
        vulnerabilitiesFound: finalVulnCount,
        technologiesDetected: technologies,
        totalTime
      });

    } catch (error) {
      console.error('Enhanced scan error:', error);
      await this.storage.updateScanStatus(scanId, 'failed');
      await this.log(scanId, 'error', `💥 Scan failed: ${error}`);
    }
  }

  private async detectTechnologies(scanId: string, targetUrl: string): Promise<string[]> {
    const technologies: Set<string> = new Set();
    
    try {
      // Check main page for technology indicators
      const response = await axios.get(targetUrl, {
        timeout: 10000,
        headers: { 'User-Agent': this.userAgent },
        validateStatus: () => true
      });

      // Analyze headers
      for (const [header, value] of Object.entries(response.headers)) {
        for (const detector of TECHNOLOGY_DETECTION_PAYLOADS.framework_detection) {
          if (detector.header && header.toLowerCase() === detector.header.toLowerCase() && 
              String(value).toLowerCase().includes(detector.indicator.toLowerCase())) {
            technologies.add(detector.indicator);
            await this.log(scanId, 'info', `🔧 Detected technology: ${detector.indicator} (${detector.description})`);
          }
        }
      }

      // Analyze response body
      const $ = cheerio.load(response.data);
      
      // Check for CMS indicators
      for (const detector of TECHNOLOGY_DETECTION_PAYLOADS.cms_detection) {
        try {
          const cmsResponse = await axios.get(`${targetUrl}${detector.path}`, {
            timeout: 5000,
            headers: { 'User-Agent': this.userAgent },
            validateStatus: () => true
          });
          
          if (cmsResponse.status < 404) {
            technologies.add(detector.indicator);
            await this.log(scanId, 'info', `🎯 Detected CMS: ${detector.indicator} (${detector.description})`);
          }
        } catch (error) {
          // CMS not detected
        }
      }

      // Check for JavaScript frameworks
      const scriptTags = $('script').map((i, el) => $(el).attr('src')).get();
      const scriptContent = $('script').map((i, el) => $(el).html()).get().join(' ');
      
      if (scriptContent.includes('React') || scriptTags.some(src => src && src.includes('react'))) {
        technologies.add('React');
        await this.log(scanId, 'info', '⚛️ Detected technology: React');
      }
      
      if (scriptContent.includes('Vue') || scriptTags.some(src => src && src.includes('vue'))) {
        technologies.add('Vue.js');
        await this.log(scanId, 'info', '🟢 Detected technology: Vue.js');
      }
      
      if (scriptContent.includes('Angular') || scriptTags.some(src => src && src.includes('angular'))) {
        technologies.add('Angular');
        await this.log(scanId, 'info', '🔺 Detected technology: Angular');
      }

      if (scriptContent.includes('jQuery') || scriptTags.some(src => src && src.includes('jquery'))) {
        technologies.add('jQuery');
        await this.log(scanId, 'info', '💰 Detected technology: jQuery');
      }

    } catch (error) {
      await this.log(scanId, 'warn', `⚠️ Technology detection failed: ${error}`);
    }

    return Array.from(technologies);
  }

  private async comprehensiveDiscovery(scanId: string, baseUrl: string) {
    const discoveredAssets = {
      endpoints: new Set<string>(),
      parameters: new Set<string>(),
      forms: [] as Array<{action: string, method: string, inputs: string[]}>,
      apiEndpoints: new Set<string>(),
      adminPaths: new Set<string>()
    };

    try {
      // Crawl main page for links and forms
      const response = await axios.get(baseUrl, {
        timeout: 10000,
        headers: { 'User-Agent': this.userAgent },
        validateStatus: () => true
      });

      const $ = cheerio.load(response.data);
      
      // Extract all links
      $('a[href]').each((i, el) => {
        const href = $(el).attr('href');
        if (href && !href.startsWith('http') && !href.startsWith('mailto:') && !href.startsWith('tel:')) {
          discoveredAssets.endpoints.add(href);
        }
      });

      // Extract forms and their inputs
      $('form').each((i, el) => {
        const action = $(el).attr('action') || '/';
        const method = $(el).attr('method') || 'GET';
        const inputs: string[] = [];
        
        $(el).find('input[name], select[name], textarea[name]').each((j, input) => {
          const name = $(input).attr('name');
          if (name) {
            inputs.push(name);
            discoveredAssets.parameters.add(name);
          }
        });
        
        discoveredAssets.forms.push({ action, method, inputs });
      });

      // Common endpoint discovery
      const commonPaths = [
        // Authentication paths
        '/login', '/signin', '/auth', '/authenticate', '/session',
        '/register', '/signup', '/create-account', '/join',
        '/logout', '/signout', '/disconnect',
        
        // Admin paths
        '/admin', '/administrator', '/admin.php', '/admin/',
        '/control-panel', '/cp', '/backend', '/manage',
        '/wp-admin', '/wp-login.php', '/wp-content',
        
        // API paths
        '/api', '/api/v1', '/api/v2', '/rest', '/graphql',
        '/api/users', '/api/auth', '/api/login', '/api/admin',
        '/api/config', '/api/status', '/api/health',
        
        // Common web paths
        '/search', '/contact', '/about', '/help', '/support',
        '/profile', '/account', '/settings', '/preferences',
        '/dashboard', '/panel', '/console',
        '/upload', '/download', '/files', '/documents',
        '/images', '/assets', '/static', '/public',
        
        // Development/Debug paths
        '/debug', '/test', '/dev', '/development',
        '/phpinfo.php', '/info.php', '/config.php',
        '/.env', '/config.json', '/package.json',
        '/composer.json', '/web.config',
        
        // Backup/Archive paths
        '/backup', '/backups', '/db', '/database',
        '/dump', '/export', '/archive',
        
        // Documentation paths
        '/docs', '/documentation', '/api-docs',
        '/swagger', '/openapi', '/readme'
      ];

      let discoveredCount = 0;
      for (const path of commonPaths) {
        try {
          const testResponse = await axios.get(`${baseUrl}${path}`, {
            timeout: 5000,
            headers: { 'User-Agent': this.userAgent },
            validateStatus: () => true
          });
          
          if (testResponse.status < 500 && testResponse.status !== 404) {
            discoveredAssets.endpoints.add(path);
            discoveredCount++;
            
            if (path.includes('admin') || path.includes('control') || path.includes('manage')) {
              discoveredAssets.adminPaths.add(path);
            }
            
            if (path.includes('api') || path.includes('rest') || path.includes('graphql')) {
              discoveredAssets.apiEndpoints.add(path);
            }
          }
        } catch (error) {
          // Endpoint doesn't exist or network error
        }
      }

      await this.log(scanId, 'info', `🌐 Discovered ${discoveredCount} accessible endpoints`);
      await this.log(scanId, 'info', `📝 Found ${discoveredAssets.forms.length} forms with ${discoveredAssets.parameters.size} parameters`);
      
      if (discoveredAssets.adminPaths.size > 0) {
        await this.log(scanId, 'warn', `🚨 Found ${discoveredAssets.adminPaths.size} admin paths: ${Array.from(discoveredAssets.adminPaths).join(', ')}`);
      }
      
      if (discoveredAssets.apiEndpoints.size > 0) {
        await this.log(scanId, 'info', `🔌 Found ${discoveredAssets.apiEndpoints.size} API endpoints`);
      }

    } catch (error) {
      await this.log(scanId, 'error', `❌ Discovery phase failed: ${error}`);
    }

    return discoveredAssets;
  }

  private generateTestTargets(discoveredAssets: any) {
    const targets = [];
    
    // Add discovered endpoints
    for (const endpoint of discoveredAssets.endpoints) {
      targets.push({ url: endpoint, type: 'endpoint', parameters: [] });
    }
    
    // Add forms with their parameters
    for (const form of discoveredAssets.forms) {
      targets.push({ 
        url: form.action, 
        type: 'form', 
        method: form.method,
        parameters: form.inputs 
      });
    }
    
    // Add API endpoints
    for (const apiEndpoint of discoveredAssets.apiEndpoints) {
      targets.push({ url: apiEndpoint, type: 'api', parameters: [] });
    }
    
    // Ensure we have at least root path
    if (targets.length === 0) {
      targets.push({ url: '/', type: 'default', parameters: [] });
    }
    
    return targets;
  }

  private async testVulnerabilityType(scanId: string, baseUrl: string, target: any, vulnType: string) {
    const fullUrl = target.url.startsWith('http') ? target.url : `${baseUrl}${target.url}`;
    
    switch (vulnType) {
      case 'sql_injection':
        await this.testEnhancedSQLInjection(scanId, fullUrl, target);
        break;
      case 'xss':
        await this.testEnhancedXSS(scanId, fullUrl, target);
        break;
      case 'lfi':
        await this.testEnhancedLFI(scanId, fullUrl, target);
        break;
      case 'command_injection':
        await this.testEnhancedCommandInjection(scanId, fullUrl, target);
        break;
      case 'ssrf':
        await this.testSSRF(scanId, fullUrl, target);
        break;
      case 'xxe':
        await this.testXXE(scanId, fullUrl, target);
        break;
      case 'csrf':
        await this.testCSRF(scanId, fullUrl, target);
        break;
      case 'idor':
        await this.testIDOR(scanId, fullUrl, target);
        break;
      case 'nosql_injection':
        await this.testNoSQLInjection(scanId, fullUrl, target);
        break;
      case 'template_injection':
        await this.testTemplateInjection(scanId, fullUrl, target);
        break;
    }
  }

  private async testEnhancedSQLInjection(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.sql_injection;
    
    for (const payload of payloads) {
      try {
        // Test GET parameters
        const testUrl = `${url}?id=${encodeURIComponent(payload.payload)}`;
        const response = await axios.get(testUrl, {
          timeout: 10000,
          headers: { 'User-Agent': this.userAgent },
          validateStatus: () => true
        });

        if (this.detectSQLInjection(response.data, response.status)) {
          await this.reportVulnerability(scanId, {
            title: 'SQL Injection',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'id',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-89',
            remediation: 'Use parameterized queries and input validation'
          });
          
          await this.log(scanId, 'vuln', `🚨 SQL Injection found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return; // Stop after first detection for this endpoint
        }

        // Test POST parameters if form target
        if (target.type === 'form' && target.parameters.length > 0) {
          const postData: any = {};
          target.parameters.forEach((param: string) => {
            postData[param] = payload.payload;
          });

          const postResponse = await axios.post(url, postData, {
            timeout: 10000,
            headers: { 
              'User-Agent': this.userAgent,
              'Content-Type': 'application/json'
            },
            validateStatus: () => true
          });

          if (this.detectSQLInjection(postResponse.data, postResponse.status)) {
            await this.reportVulnerability(scanId, {
              title: 'SQL Injection (POST)',
              description: payload.description,
              severity: payload.risk,
              location: url,
              parameter: target.parameters.join(', '),
              payload: payload.payload,
              response: postResponse.data.substring(0, 1000),
              cwe: 'CWE-89',
              remediation: 'Use parameterized queries and input validation'
            });
            
            await this.log(scanId, 'vuln', `🚨 POST SQL Injection found: ${payload.description}`);
            return;
          }
        }

      } catch (error) {
        // Network error or timeout - continue testing
      }
    }
  }

  private async testEnhancedXSS(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.xss;
    
    for (const payload of payloads) {
      try {
        // Test reflected XSS
        const testUrl = `${url}?q=${encodeURIComponent(payload.payload)}`;
        const response = await axios.get(testUrl, {
          timeout: 10000,
          headers: { 'User-Agent': this.userAgent },
          validateStatus: () => true
        });

        if (response.data.includes(payload.payload) || this.detectXSSPatterns(response.data)) {
          await this.reportVulnerability(scanId, {
            title: 'Cross-Site Scripting (XSS)',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'q',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-79',
            remediation: 'Implement proper output encoding and Content Security Policy'
          });
          
          await this.log(scanId, 'vuln', `🚨 XSS found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testEnhancedLFI(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.lfi;
    
    for (const payload of payloads) {
      try {
        const testUrl = `${url}?file=${encodeURIComponent(payload.payload)}`;
        const response = await axios.get(testUrl, {
          timeout: 10000,
          headers: { 'User-Agent': this.userAgent },
          validateStatus: () => true
        });

        if (this.detectLFI(response.data)) {
          await this.reportVulnerability(scanId, {
            title: 'Local File Inclusion (LFI)',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'file',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-22',
            remediation: 'Validate and sanitize file paths, use allow-lists'
          });
          
          await this.log(scanId, 'vuln', `🚨 LFI found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testEnhancedCommandInjection(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.command_injection;
    
    for (const payload of payloads) {
      try {
        const response = await axios.post(url, {
          cmd: payload.payload,
          command: payload.payload,
          execute: payload.payload
        }, {
          timeout: 15000, // Longer timeout for command injection
          headers: { 
            'User-Agent': this.userAgent,
            'Content-Type': 'application/json'
          },
          validateStatus: () => true
        });

        if (this.detectCommandInjection(response.data)) {
          await this.reportVulnerability(scanId, {
            title: 'Command Injection',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'cmd',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-78',
            remediation: 'Avoid executing user input, use allow-lists and input validation'
          });
          
          await this.log(scanId, 'vuln', `🚨 Command Injection found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testSSRF(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.ssrf;
    
    for (const payload of payloads) {
      try {
        const response = await axios.post(url, {
          url: payload.payload,
          link: payload.payload,
          fetch: payload.payload
        }, {
          timeout: 10000,
          headers: { 
            'User-Agent': this.userAgent,
            'Content-Type': 'application/json'
          },
          validateStatus: () => true
        });

        if (this.detectSSRF(response.data, payload.payload)) {
          await this.reportVulnerability(scanId, {
            title: 'Server-Side Request Forgery (SSRF)',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'url',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-918',
            remediation: 'Validate and whitelist allowed URLs, implement proper input filtering'
          });
          
          await this.log(scanId, 'vuln', `🚨 SSRF found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testXXE(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.xxe;
    
    for (const payload of payloads) {
      try {
        const response = await axios.post(url, payload.payload, {
          timeout: 10000,
          headers: { 
            'User-Agent': this.userAgent,
            'Content-Type': 'application/xml'
          },
          validateStatus: () => true
        });

        if (this.detectXXE(response.data)) {
          await this.reportVulnerability(scanId, {
            title: 'XML External Entity (XXE)',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'xml',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-611',
            remediation: 'Disable external entity processing in XML parsers'
          });
          
          await this.log(scanId, 'vuln', `🚨 XXE found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testCSRF(scanId: string, url: string, target: any) {
    try {
      // Check for CSRF protection on forms
      if (target.type === 'form') {
        const response = await axios.post(url, {
          action: 'update_profile',
          email: 'test@example.com'
        }, {
          timeout: 10000,
          headers: { 
            'User-Agent': this.userAgent,
            'Content-Type': 'application/json'
          },
          validateStatus: () => true
        });

        // Check if request was accepted without CSRF token
        if (response.status === 200 && !this.detectCSRFProtection(response.data)) {
          await this.reportVulnerability(scanId, {
            title: 'Cross-Site Request Forgery (CSRF)',
            description: 'Missing CSRF protection on state-changing operations',
            severity: 'high',
            location: url,
            parameter: 'All form parameters',
            payload: '{"action": "update_profile", "email": "attacker@evil.com"}',
            response: response.data.substring(0, 1000),
            cwe: 'CWE-352',
            remediation: 'Implement CSRF tokens for all state-changing operations'
          });
          
          await this.log(scanId, 'vuln', `🚨 CSRF protection missing - Risk: HIGH`);
        }
      }

    } catch (error) {
      // Network error or timeout
    }
  }

  private async testIDOR(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.idor;
    
    for (const payload of payloads) {
      try {
        const testUrl = `${url}/${payload.payload}`;
        const response = await axios.get(testUrl, {
          timeout: 10000,
          headers: { 'User-Agent': this.userAgent },
          validateStatus: () => true
        });

        if (this.detectIDOR(response.data, response.status)) {
          await this.reportVulnerability(scanId, {
            title: 'Insecure Direct Object Reference (IDOR)',
            description: payload.description,
            severity: payload.risk,
            location: testUrl,
            parameter: 'id',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-639',
            remediation: 'Implement proper access controls and object-level authorization'
          });
          
          await this.log(scanId, 'vuln', `🚨 IDOR found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testNoSQLInjection(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.nosql_injection;
    
    for (const payload of payloads) {
      try {
        const response = await axios.post(url, {
          username: payload.payload,
          password: 'test'
        }, {
          timeout: 10000,
          headers: { 
            'User-Agent': this.userAgent,
            'Content-Type': 'application/json'
          },
          validateStatus: () => true
        });

        if (this.detectNoSQLInjection(response.data, response.status)) {
          await this.reportVulnerability(scanId, {
            title: 'NoSQL Injection',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'username',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-943',
            remediation: 'Use parameterized queries and proper input validation for NoSQL databases'
          });
          
          await this.log(scanId, 'vuln', `🚨 NoSQL Injection found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  private async testTemplateInjection(scanId: string, url: string, target: any) {
    const payloads = ENHANCED_PAYLOADS.template_injection;
    
    for (const payload of payloads) {
      try {
        const testUrl = `${url}?template=${encodeURIComponent(payload.payload)}`;
        const response = await axios.get(testUrl, {
          timeout: 10000,
          headers: { 'User-Agent': this.userAgent },
          validateStatus: () => true
        });

        if (this.detectTemplateInjection(response.data, payload.payload)) {
          await this.reportVulnerability(scanId, {
            title: 'Template Injection',
            description: payload.description,
            severity: payload.risk,
            location: url,
            parameter: 'template',
            payload: payload.payload,
            response: response.data.substring(0, 1000),
            cwe: 'CWE-94',
            remediation: 'Sanitize template input and use safe template engines'
          });
          
          await this.log(scanId, 'vuln', `🚨 Template Injection found: ${payload.description} - Risk: ${payload.risk.toUpperCase()}`);
          return;
        }

      } catch (error) {
        // Network error or timeout
      }
    }
  }

  // Enhanced detection methods
  private detectSQLInjection(response: string, status: number): boolean {
    const sqlErrors = [
      'mysql_fetch_array', 'ORA-', 'Microsoft OLE DB Provider',
      'PostgreSQL query failed', 'SQLite error', 'sqlite3.OperationalError',
      'Warning: mysql_', 'MySQL syntax error', 'Incorrect syntax near',
      'OLE DB provider', 'Microsoft JET Database', 'ODBC MySQL Driver',
      'java.sql.SQLException', 'Oracle error', 'DB2 SQL error',
      'Sybase message', 'SQL Server Native Client error'
    ];
    
    return sqlErrors.some(error => response.toLowerCase().includes(error.toLowerCase())) ||
           (status === 500 && response.toLowerCase().includes('sql'));
  }

  private detectXSSPatterns(response: string): boolean {
    const xssPatterns = [
      '<script', 'javascript:', 'onerror=', 'onload=', 'onclick=',
      'alert(', 'confirm(', 'prompt(', 'document.cookie',
      'eval(', 'setTimeout(', 'setInterval('
    ];
    
    return xssPatterns.some(pattern => response.toLowerCase().includes(pattern));
  }

  private detectLFI(response: string): boolean {
    const indicators = [
      'root:x:', '/etc/passwd', '[boot loader]', 'Loading please wait',
      'System Volume Information', 'Program Files', 'WINDOWS\\system32',
      'bin/bash', 'bin/sh', 'sbin/nologin', 'home/', 'usr/bin'
    ];
    
    return indicators.some(indicator => response.includes(indicator));
  }

  private detectCommandInjection(response: string): boolean {
    const indicators = [
      'uid=', 'gid=', 'groups=', 'Windows IP Configuration',
      'Volume in drive', 'Directory of', 'total 0', 'bin/', 'usr/',
      'drwxr-xr-x', '-rw-r--r--', 'PING', 'ttl=', 'time='
    ];
    
    return indicators.some(indicator => response.includes(indicator));
  }

  private detectSSRF(response: string, payload: string): boolean {
    // Check for internal network responses, metadata services, or specific payload indicators
    const indicators = [
      'metadata', 'localhost', '127.0.0.1', 'internal', 'private',
      'Connection refused', 'No route to host', 'timeout'
    ];
    
    return indicators.some(indicator => response.toLowerCase().includes(indicator)) ||
           response.includes('169.254.169.254') || response.includes('metadata.google.internal');
  }

  private detectXXE(response: string): boolean {
    const indicators = [
      'root:x:', '/etc/passwd', 'ENTITY', 'DOCTYPE',
      'XML parsing error', 'External entity'
    ];
    
    return indicators.some(indicator => response.includes(indicator));
  }

  private detectCSRFProtection(response: string): boolean {
    const protectionIndicators = [
      'csrf', 'token', '_token', 'authenticity_token',
      'csrf_token', '__RequestVerificationToken', 'csrfmiddlewaretoken'
    ];
    
    return protectionIndicators.some(indicator => response.toLowerCase().includes(indicator));
  }

  private detectIDOR(response: string, status: number): boolean {
    if (status !== 200 || response.length < 100) return false;
    
    const sensitivePatterns = [
      'password', 'email', 'ssn', 'admin', 'user_id', 'private',
      'confidential', 'secret', 'token', 'key', 'balance'
    ];
    
    return sensitivePatterns.some(pattern => response.toLowerCase().includes(pattern));
  }

  private detectNoSQLInjection(response: string, status: number): boolean {
    const indicators = [
      'MongoError', 'CastError', 'ValidationError', 'MongoDB',
      'Cannot convert', 'Invalid ObjectId', '$where'
    ];
    
    return indicators.some(indicator => response.includes(indicator)) ||
           (status === 200 && response.includes('true'));
  }

  private detectTemplateInjection(response: string, payload: string): boolean {
    // Check if template was executed (e.g., {{7*7}} returns 49)
    if (payload.includes('7*7') && response.includes('49')) return true;
    if (payload.includes('{{') && response.includes('config')) return true;
    
    const indicators = [
      'TemplateError', 'UndefinedError', 'Jinja2', 'Template',
      'SyntaxError', 'NameError'
    ];
    
    return indicators.some(indicator => response.includes(indicator));
  }

  private async getVulnerabilityCount(scanId: string): Promise<number> {
    try {
      return await this.storage.getVulnerabilityCount(scanId);
    } catch (error) {
      return 0;
    }
  }

  private async reportVulnerability(scanId: string, vuln: any) {
    await this.storage.createVulnerability({
      scanId,
      ...vuln
    });

    this.broadcastToScan(scanId, {
      type: 'vulnerability',
      vulnerability: vuln
    });
  }

  private async log(scanId: string, level: string, message: string) {
    await this.storage.createScanLog({
      scanId,
      level,
      message
    });

    this.broadcastToScan(scanId, {
      type: 'log',
      log: { level, message, timestamp: new Date().toISOString() }
    });
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}