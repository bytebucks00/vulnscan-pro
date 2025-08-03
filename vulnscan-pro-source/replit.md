# VulnScan Pro - Web Vulnerability Scanner

## Overview

VulnScan Pro is a professional web-based vulnerability scanner built with modern web technologies. The application provides comprehensive security assessment capabilities, allowing users to scan websites for common vulnerabilities including SQL injection, XSS, CSRF, IDOR, command injection, and file inclusion attacks. It features real-time scanning progress, detailed vulnerability reporting, and professional PDF report generation.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Full-Stack Architecture

The application follows a modern full-stack architecture with clear separation between frontend, backend, and database layers:

**Frontend**: React-based SPA using TypeScript, with Vite as the build tool and development server. The UI is built with shadcn/ui components and Tailwind CSS for styling, providing a modern and responsive interface.

**Backend**: Express.js server with TypeScript, implementing RESTful APIs for scan management and WebSocket connections for real-time updates during scanning operations.

**Database**: PostgreSQL with Drizzle ORM for type-safe database operations and schema management.

### Database Design

The application uses a relational database schema with three core entities:

- **Scans**: Stores scan configurations, status, progress, and metadata
- **Vulnerabilities**: Stores discovered security issues with detailed information including severity, location, payloads, and remediation advice  
- **Scan Logs**: Captures real-time logging information during scan execution

### Real-Time Communication

WebSocket integration enables live updates during scanning operations, broadcasting progress updates, log messages, and vulnerability discoveries to connected clients without requiring page refreshes.

### Vulnerability Detection Engine

The scanning engine implements multiple vulnerability detection techniques:

- **Payload Injection**: Systematic testing of input parameters with known attack vectors
- **Response Analysis**: Intelligent parsing of server responses to identify potential vulnerabilities
- **Pattern Matching**: Recognition of common vulnerability indicators in application behavior
- **Severity Classification**: Automatic categorization based on industry standards (Critical, High, Medium, Low)

### Report Generation

Professional PDF report generation using PDFKit, providing detailed vulnerability assessments including proof-of-concept demonstrations, severity analysis, and remediation recommendations.

### State Management

Frontend state management using TanStack Query for server state synchronization, with custom hooks for WebSocket integration and real-time data updates.

## External Dependencies

**Database Infrastructure**: Neon Database (PostgreSQL) for primary data storage with connection pooling for optimal performance.

**UI Framework**: Radix UI primitives providing accessible, unstyled components as the foundation for the design system.

**Styling**: Tailwind CSS for utility-first styling with a custom design system including vulnerability-specific color schemes.

**Build Tools**: Vite for frontend development and building, with ESBuild for backend compilation.

**WebSocket**: Native WebSocket implementation for real-time bidirectional communication between client and server.

**PDF Generation**: PDFKit for creating professional vulnerability assessment reports.

**HTTP Client**: Axios for making HTTP requests during vulnerability scanning operations.

**Form Handling**: React Hook Form with Zod validation for type-safe form management and validation.

**Development Tools**: Replit-specific plugins for development environment integration and error handling.