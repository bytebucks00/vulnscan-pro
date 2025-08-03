import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { TrendingUp, Shield } from "lucide-react";
import { useWebSocket } from "@/hooks/useWebSocket";

interface LiveScanProgressProps {
  currentScan: any;
}

export default function LiveScanProgress({ currentScan }: LiveScanProgressProps) {
  const { data: vulnerabilitySummary = [] } = useQuery<Array<{severity: string, count: number}>>({
    queryKey: ["/api/scans", currentScan?.id, "summary"],
    enabled: !!currentScan?.id,
    refetchInterval: 5000
  });

  const { data: realtimeData } = useWebSocket(currentScan?.id);

  if (!currentScan) return null;

  const progress = realtimeData?.progress || currentScan.progress || 0;
  const completed = realtimeData?.completed || 0;
  const total = realtimeData?.total || 0;
  const currentTest = realtimeData?.currentTest || "Initializing...";

  const severityData = [
    { name: "Critical", count: 0, color: "bg-red-500", bgColor: "bg-red-50", borderColor: "border-red-200", textColor: "text-red-800" },
    { name: "High", count: 0, color: "bg-orange-500", bgColor: "bg-orange-50", borderColor: "border-orange-200", textColor: "text-orange-800" },
    { name: "Medium", count: 0, color: "bg-yellow-500", bgColor: "bg-yellow-50", borderColor: "border-yellow-200", textColor: "text-yellow-800" },
    { name: "Low", count: 0, color: "bg-blue-500", bgColor: "bg-blue-50", borderColor: "border-blue-200", textColor: "text-blue-800" }
  ];

  // Update counts from API data
  if (vulnerabilitySummary) {
    vulnerabilitySummary.forEach((item: any) => {
      const severity = severityData.find(s => s.name.toLowerCase() === item.severity);
      if (severity) severity.count = item.count;
    });
  }

  const totalVulnerabilities = severityData.reduce((sum, item) => sum + item.count, 0);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
      <Card>
        <CardHeader className="border-b border-gray-200">
          <CardTitle className="flex items-center">
            <TrendingUp className="text-primary mr-2" />
            Scan Progress
          </CardTitle>
        </CardHeader>
        <CardContent className="p-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium text-gray-700">Overall Progress</span>
              <span className="text-sm text-gray-600">{progress}%</span>
            </div>
            <Progress value={progress} className="w-full h-3" />
            
            <div className="grid grid-cols-2 gap-4 pt-4">
              <div className="text-center">
                <div className="text-2xl font-bold text-gray-900">{completed}</div>
                <div className="text-xs text-gray-500">Tests Completed</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold text-red-600">{totalVulnerabilities}</div>
                <div className="text-xs text-gray-500">Vulnerabilities Found</div>
              </div>
            </div>
            
            {/* Current Test */}
            <div className="pt-4 border-t border-gray-200">
              <div className="flex items-center space-x-2 text-sm">
                <div className="w-2 h-2 bg-primary rounded-full animate-pulse"></div>
                <span className="text-gray-600">Testing:</span>
                <span className="font-mono text-xs text-gray-900">{currentTest}</span>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Vulnerability Summary */}
      <Card>
        <CardHeader className="border-b border-gray-200">
          <CardTitle className="flex items-center">
            <Shield className="text-primary mr-2" />
            Security Overview
          </CardTitle>
        </CardHeader>
        <CardContent className="p-6">
          <div className="space-y-4">
            {severityData.map((severity) => (
              <div 
                key={severity.name}
                className={`flex items-center justify-between p-3 ${severity.bgColor} border ${severity.borderColor} rounded-lg`}
              >
                <div className="flex items-center space-x-3">
                  <div className={`w-3 h-3 ${severity.color} rounded-full`}></div>
                  <span className={`text-sm font-medium ${severity.textColor}`}>{severity.name}</span>
                </div>
                <Badge variant="secondary" className={`text-sm font-bold ${severity.textColor}`}>
                  {severity.count}
                </Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
