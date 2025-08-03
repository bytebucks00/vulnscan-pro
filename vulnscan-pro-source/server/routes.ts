import type { Express } from "express";
import { createServer, type Server } from "http";
import { WebSocketServer, WebSocket } from "ws";
import { storage } from "./storage";
import { insertScanSchema } from "@shared/schema";
import { EnhancedVulnerabilityScanner } from "./scanner/enhancedScanner";
import { ReportGenerator } from "./scanner/reportGenerator";

export async function registerRoutes(app: Express): Promise<Server> {
  const httpServer = createServer(app);
  
  // WebSocket server for real-time updates
  const wss = new WebSocketServer({ server: httpServer, path: '/ws' });
  
  // Store active WebSocket connections by scan ID
  const scanConnections = new Map<string, Set<WebSocket>>();

  wss.on('connection', (ws) => {
    let currentScanId: string | null = null;

    ws.on('message', (message) => {
      try {
        const data = JSON.parse(message.toString());
        if (data.type === 'subscribe' && data.scanId) {
          currentScanId = data.scanId;
          if (currentScanId && !scanConnections.has(currentScanId)) {
            scanConnections.set(currentScanId, new Set());
          }
          if (currentScanId) {
            scanConnections.get(currentScanId)!.add(ws);
          }
        }
      } catch (e) {
        console.error('Invalid WebSocket message:', e);
      }
    });

    ws.on('close', () => {
      if (currentScanId && scanConnections.has(currentScanId)) {
        scanConnections.get(currentScanId)!.delete(ws);
        if (scanConnections.get(currentScanId)!.size === 0) {
          scanConnections.delete(currentScanId);
        }
      }
    });
  });

  // Broadcast function for real-time updates
  function broadcastToScan(scanId: string, data: any) {
    const connections = scanConnections.get(scanId);
    if (connections) {
      const message = JSON.stringify(data);
      connections.forEach(ws => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(message);
        }
      });
    }
  }

  // API Routes

  // Get recent scans
  app.get("/api/scans", async (req, res) => {
    try {
      const scans = await storage.getRecentScans();
      res.json(scans);
    } catch (error) {
      console.error("Error fetching scans:", error);
      res.status(500).json({ message: "Failed to fetch scans" });
    }
  });

  // Get scan details
  app.get("/api/scans/:id", async (req, res) => {
    try {
      const scan = await storage.getScan(req.params.id);
      if (!scan) {
        return res.status(404).json({ message: "Scan not found" });
      }
      res.json(scan);
    } catch (error) {
      console.error("Error fetching scan:", error);
      res.status(500).json({ message: "Failed to fetch scan" });
    }
  });

  // Start new scan
  app.post("/api/scans", async (req, res) => {
    try {
      const scanData = insertScanSchema.parse(req.body);
      
      // Validate URL
      try {
        new URL(scanData.targetUrl);
      } catch {
        return res.status(400).json({ message: "Invalid URL provided" });
      }

      const scan = await storage.createScan(scanData);
      
      // Start scanning process
      const scanner = new EnhancedVulnerabilityScanner(storage, broadcastToScan);
      scanner.startScan(scan.id, scanData.targetUrl, scanData.scanConfig);

      res.json(scan);
    } catch (error) {
      console.error("Error creating scan:", error);
      res.status(500).json({ message: "Failed to create scan" });
    }
  });

  // Get vulnerabilities for a scan
  app.get("/api/scans/:id/vulnerabilities", async (req, res) => {
    try {
      const vulnerabilities = await storage.getVulnerabilitiesByScan(req.params.id);
      res.json(vulnerabilities);
    } catch (error) {
      console.error("Error fetching vulnerabilities:", error);
      res.status(500).json({ message: "Failed to fetch vulnerabilities" });
    }
  });

  // Get vulnerability summary
  app.get("/api/scans/:id/summary", async (req, res) => {
    try {
      const counts = await storage.getVulnerabilityCountsBySeverity(req.params.id);
      res.json(counts);
    } catch (error) {
      console.error("Error fetching vulnerability summary:", error);
      res.status(500).json({ message: "Failed to fetch summary" });
    }
  });

  // Get scan logs
  app.get("/api/scans/:id/logs", async (req, res) => {
    try {
      const logs = await storage.getScanLogs(req.params.id);
      res.json(logs);
    } catch (error) {
      console.error("Error fetching logs:", error);
      res.status(500).json({ message: "Failed to fetch logs" });
    }
  });

  // Generate PDF report
  app.get("/api/scans/:id/report", async (req, res) => {
    try {
      const scan = await storage.getScan(req.params.id);
      if (!scan) {
        return res.status(404).json({ message: "Scan not found" });
      }

      const vulnerabilities = await storage.getVulnerabilitiesByScan(req.params.id);
      const reportGenerator = new ReportGenerator();
      const pdfBuffer = await reportGenerator.generateReport(scan, vulnerabilities);

      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="vulnerability-report-${scan.id}.pdf"`);
      res.send(pdfBuffer);
    } catch (error) {
      console.error("Error generating report:", error);
      res.status(500).json({ message: "Failed to generate report" });
    }
  });

  return httpServer;
}
