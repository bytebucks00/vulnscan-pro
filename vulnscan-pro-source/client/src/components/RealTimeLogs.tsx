import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Terminal, Pause, Download } from "lucide-react";
import { useWebSocket } from "@/hooks/useWebSocket";

interface RealTimeLogsProps {
  scanId?: string;
}

export default function RealTimeLogs({ scanId }: RealTimeLogsProps) {
  const logsEndRef = useRef<HTMLDivElement>(null);
  
  const { data: logs = [] } = useQuery<Array<{level: string, message: string, timestamp: string}>>({
    queryKey: ["/api/scans", scanId, "logs"],
    enabled: !!scanId,
    refetchInterval: 2000
  });

  const { data: realtimeData } = useWebSocket(scanId);

  useEffect(() => {
    if (logsEndRef.current) {
      logsEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, realtimeData]);

  const formatTimestamp = (timestamp: string) => {
    return new Date(timestamp).toLocaleTimeString();
  };

  const getLogColor = (level: string) => {
    switch (level) {
      case 'info': return 'text-blue-400';
      case 'warn': return 'text-yellow-400';
      case 'error': return 'text-red-400';
      case 'vuln': return 'text-red-400';
      default: return 'text-gray-300';
    }
  };

  const allLogs = [...(logs || [])];
  if (realtimeData?.log) {
    allLogs.unshift(realtimeData.log);
  }

  return (
    <Card className="mb-6">
      <CardHeader className="border-b border-gray-200">
        <div className="flex items-center justify-between">
          <CardTitle className="flex items-center">
            <Terminal className="text-primary mr-2" />
            Live Scan Logs
          </CardTitle>
          <div className="flex items-center space-x-2">
            <Button variant="outline" size="sm">
              <Pause className="mr-1 h-4 w-4" />
              Pause
            </Button>
            <Button variant="outline" size="sm">
              <Download className="mr-1 h-4 w-4" />
              Export
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="p-6">
        <div className="bg-gray-900 rounded-lg p-4 font-mono text-sm h-64 overflow-y-auto">
          <div className="space-y-1 text-gray-300">
            {allLogs.length === 0 ? (
              <div className="text-gray-500">No logs available. Start a scan to see real-time updates.</div>
            ) : (
              allLogs.map((log, index) => (
                <div key={index} className="flex items-start space-x-2">
                  <span className="text-green-400 flex-shrink-0">
                    [{formatTimestamp(log.timestamp)}]
                  </span>
                  <span className={`${getLogColor(log.level)} flex-shrink-0 uppercase font-semibold`}>
                    {log.level}
                  </span>
                  <span className="text-gray-300 break-words">{log.message}</span>
                </div>
              ))
            )}
            {scanId && (
              <div className="flex items-start space-x-2">
                <span className="text-green-400">
                  [{formatTimestamp(new Date().toISOString())}]
                </span>
                <span className="text-blue-400">INFO</span>
                <span className="text-gray-300 animate-pulse">► Scanning in progress...</span>
              </div>
            )}
            <div ref={logsEndRef} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
