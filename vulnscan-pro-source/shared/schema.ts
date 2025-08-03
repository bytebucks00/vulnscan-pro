import { sql } from "drizzle-orm";
import { pgTable, text, varchar, timestamp, jsonb, integer, boolean } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod";

export const scans = pgTable("scans", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  targetUrl: text("target_url").notNull(),
  status: varchar("status", { length: 50 }).notNull().default("pending"), // pending, running, completed, failed
  progress: integer("progress").notNull().default(0),
  scanConfig: jsonb("scan_config").notNull(),
  startedAt: timestamp("started_at").defaultNow(),
  completedAt: timestamp("completed_at"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

export const vulnerabilities = pgTable("vulnerabilities", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id").notNull().references(() => scans.id),
  title: text("title").notNull(),
  description: text("description").notNull(),
  severity: varchar("severity", { length: 20 }).notNull(), // critical, high, medium, low
  location: text("location").notNull(),
  parameter: text("parameter"),
  payload: text("payload"),
  response: text("response"),
  cwe: varchar("cwe", { length: 20 }),
  cve: varchar("cve", { length: 20 }),
  remediation: text("remediation"),
  discoveredAt: timestamp("discovered_at").defaultNow(),
});

export const scanLogs = pgTable("scan_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id").notNull().references(() => scans.id),
  level: varchar("level", { length: 10 }).notNull(), // info, warn, error, vuln
  message: text("message").notNull(),
  timestamp: timestamp("timestamp").defaultNow(),
});

export const insertScanSchema = createInsertSchema(scans).pick({
  targetUrl: true,
  scanConfig: true,
});

export const insertVulnerabilitySchema = createInsertSchema(vulnerabilities).pick({
  scanId: true,
  title: true,
  description: true,
  severity: true,
  location: true,
  parameter: true,
  payload: true,
  response: true,
  cwe: true,
  cve: true,
  remediation: true,
});

export const insertScanLogSchema = createInsertSchema(scanLogs).pick({
  scanId: true,
  level: true,
  message: true,
});

export type Scan = typeof scans.$inferSelect;
export type InsertScan = z.infer<typeof insertScanSchema>;
export type Vulnerability = typeof vulnerabilities.$inferSelect;
export type InsertVulnerability = z.infer<typeof insertVulnerabilitySchema>;
export type ScanLog = typeof scanLogs.$inferSelect;
export type InsertScanLog = z.infer<typeof insertScanLogSchema>;
