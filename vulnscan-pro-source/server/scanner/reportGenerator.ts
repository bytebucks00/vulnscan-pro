import PDFDocument from 'pdfkit';
import { Scan, Vulnerability } from '@shared/schema';

export class ReportGenerator {
  async generateReport(scan: Scan, vulnerabilities: Vulnerability[]): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      try {
        const doc = new PDFDocument({ margin: 50 });
        const buffers: Buffer[] = [];

        doc.on('data', buffers.push.bind(buffers));
        doc.on('end', () => {
          const pdfBuffer = Buffer.concat(buffers);
          resolve(pdfBuffer);
        });

        // Header
        doc.fontSize(24).text('VulnScan Pro - Security Assessment Report', { align: 'center' });
        doc.moveDown();
        
        // Executive Summary
        doc.fontSize(18).text('Executive Summary', { underline: true });
        doc.moveDown();
        doc.fontSize(12);
        doc.text(`Target: ${scan.targetUrl}`);
        doc.text(`Scan Date: ${scan.startedAt?.toLocaleDateString()}`);
        doc.text(`Total Vulnerabilities Found: ${vulnerabilities.length}`);
        doc.moveDown();

        // Severity Summary
        const severityCounts = this.groupBySeverity(vulnerabilities);
        doc.fontSize(14).text('Vulnerability Summary by Severity:', { underline: true });
        doc.moveDown();
        doc.fontSize(12);
        
        Object.entries(severityCounts).forEach(([severity, count]) => {
          const color = this.getSeverityColor(severity);
          doc.fillColor(color).text(`${severity.toUpperCase()}: ${count}`, { continued: false });
        });
        
        doc.fillColor('black').moveDown();

        // Detailed Findings
        doc.addPage();
        doc.fontSize(18).text('Detailed Vulnerability Findings', { underline: true });
        doc.moveDown();

        vulnerabilities.forEach((vuln, index) => {
          if (index > 0) doc.addPage();
          
          doc.fontSize(16).fillColor(this.getSeverityColor(vuln.severity)).text(`${index + 1}. ${vuln.title}`);
          doc.fillColor('black').moveDown();
          
          doc.fontSize(12);
          doc.text(`Severity: ${vuln.severity.toUpperCase()}`);
          doc.text(`Location: ${vuln.location}`);
          if (vuln.parameter) doc.text(`Parameter: ${vuln.parameter}`);
          if (vuln.cwe) doc.text(`CWE: ${vuln.cwe}`);
          doc.moveDown();
          
          doc.text('Description:', { underline: true });
          doc.text(vuln.description);
          doc.moveDown();
          
          if (vuln.payload) {
            doc.text('Proof of Concept:', { underline: true });
            doc.font('Courier').fontSize(10);
            doc.text(`Payload: ${vuln.payload}`);
            if (vuln.response) {
              doc.text(`Response: ${vuln.response.substring(0, 500)}...`);
            }
            doc.font('Helvetica').fontSize(12).moveDown();
          }
          
          if (vuln.remediation) {
            doc.text('Remediation:', { underline: true });
            doc.text(vuln.remediation);
            doc.moveDown();
          }
        });

        // Footer
        doc.addPage();
        doc.fontSize(14).text('Disclaimer', { underline: true });
        doc.moveDown();
        doc.fontSize(10);
        doc.text('This security assessment was conducted using VulnScan Pro. The results should be reviewed by security professionals. This tool should only be used on systems you own or have explicit permission to test.');

        doc.end();
      } catch (error) {
        reject(error);
      }
    });
  }

  private groupBySeverity(vulnerabilities: Vulnerability[]): Record<string, number> {
    return vulnerabilities.reduce((acc, vuln) => {
      acc[vuln.severity] = (acc[vuln.severity] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);
  }

  private getSeverityColor(severity: string): string {
    switch (severity.toLowerCase()) {
      case 'critical': return '#dc2626';
      case 'high': return '#ea580c';
      case 'medium': return '#d97706';
      case 'low': return '#2563eb';
      default: return '#000000';
    }
  }
}
