import { scans, vulnerabilities, scanLogs, type Scan, type InsertScan, type Vulnerability, type InsertVulnerability, type ScanLog, type InsertScanLog } from "@shared/schema";
import { db } from "./db";
import { eq, desc, sql } from "drizzle-orm";

export interface IStorage {
  // Scan operations
  createScan(scan: InsertScan): Promise<Scan>;
  getScan(id: string): Promise<Scan | undefined>;
  updateScanStatus(id: string, status: string, progress?: number): Promise<void>;
  updateScanCompletion(id: string): Promise<void>;
  getRecentScans(limit?: number): Promise<Scan[]>;

  // Vulnerability operations
  createVulnerability(vulnerability: InsertVulnerability): Promise<Vulnerability>;
  getVulnerabilitiesByScan(scanId: string): Promise<Vulnerability[]>;
  getVulnerabilityCountsBySeverity(scanId: string): Promise<{ severity: string; count: number }[]>;
  getVulnerabilityCount(scanId: string): Promise<number>;

  // Log operations
  createScanLog(log: InsertScanLog): Promise<ScanLog>;
  getScanLogs(scanId: string, limit?: number): Promise<ScanLog[]>;
}

export class DatabaseStorage implements IStorage {
  async createScan(insertScan: InsertScan): Promise<Scan> {
    const [scan] = await db
      .insert(scans)
      .values(insertScan)
      .returning();
    return scan;
  }

  async getScan(id: string): Promise<Scan | undefined> {
    const [scan] = await db.select().from(scans).where(eq(scans.id, id));
    return scan;
  }

  async updateScanStatus(id: string, status: string, progress?: number): Promise<void> {
    const updateData: any = { 
      status,
      updatedAt: new Date()
    };
    
    if (progress !== undefined) {
      updateData.progress = progress;
    }

    await db
      .update(scans)
      .set(updateData)
      .where(eq(scans.id, id));
  }

  async updateScanCompletion(id: string): Promise<void> {
    await db
      .update(scans)
      .set({ 
        status: "completed",
        progress: 100,
        completedAt: new Date(),
        updatedAt: new Date()
      })
      .where(eq(scans.id, id));
  }

  async getRecentScans(limit = 10): Promise<Scan[]> {
    return await db
      .select()
      .from(scans)
      .orderBy(desc(scans.createdAt))
      .limit(limit);
  }

  async createVulnerability(insertVulnerability: InsertVulnerability): Promise<Vulnerability> {
    const [vulnerability] = await db
      .insert(vulnerabilities)
      .values(insertVulnerability)
      .returning();
    return vulnerability;
  }

  async getVulnerabilitiesByScan(scanId: string): Promise<Vulnerability[]> {
    return await db
      .select()
      .from(vulnerabilities)
      .where(eq(vulnerabilities.scanId, scanId))
      .orderBy(desc(vulnerabilities.discoveredAt));
  }

  async getVulnerabilityCountsBySeverity(scanId: string): Promise<{ severity: string; count: number }[]> {
    const results = await db
      .select({ 
        severity: vulnerabilities.severity,
        count: sql<number>`count(*)::int`
      })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.scanId, scanId))
      .groupBy(vulnerabilities.severity);
    
    return results;
  }

  async getVulnerabilityCount(scanId: string): Promise<number> {
    const result = await db
      .select({ count: sql<number>`count(*)::int` })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.scanId, scanId));
    
    return result[0]?.count || 0;
  }

  async createScanLog(insertScanLog: InsertScanLog): Promise<ScanLog> {
    const [log] = await db
      .insert(scanLogs)
      .values(insertScanLog)
      .returning();
    return log;
  }

  async getScanLogs(scanId: string, limit = 100): Promise<ScanLog[]> {
    return await db
      .select()
      .from(scanLogs)
      .where(eq(scanLogs.scanId, scanId))
      .orderBy(desc(scanLogs.timestamp))
      .limit(limit);
  }
}

export const storage = new DatabaseStorage();
