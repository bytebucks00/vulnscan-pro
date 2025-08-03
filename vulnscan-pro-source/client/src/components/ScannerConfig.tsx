import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useMutation } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { Crosshair, Play, Save, Info } from "lucide-react";

const scanConfigSchema = z.object({
  targetUrl: z.string().url("Please enter a valid URL"),
  scanDepth: z.string().default("standard"),
  requestRate: z.string().default("normal"),
  enableAuth: z.boolean().default(false),
  sessionCookie: z.string().optional(),
  authHeader: z.string().optional(),
  vulnerabilityCategories: z.array(z.string()).default([
    "sql_injection", "xss", "csrf", "idor", "command_injection", "lfi"
  ])
});

type ScanConfigForm = z.infer<typeof scanConfigSchema>;

interface ScannerConfigProps {
  onScanStart: (scan: any) => void;
}

export default function ScannerConfig({ onScanStart }: ScannerConfigProps) {
  const { toast } = useToast();
  const [selectedCategories, setSelectedCategories] = useState<string[]>([
    "sql_injection", "xss", "csrf", "idor", "command_injection", "lfi"
  ]);

  const form = useForm<ScanConfigForm>({
    resolver: zodResolver(scanConfigSchema),
    defaultValues: {
      targetUrl: "",
      scanDepth: "standard",
      requestRate: "normal",
      enableAuth: false,
      sessionCookie: "",
      authHeader: "",
      vulnerabilityCategories: selectedCategories
    }
  });

  const startScanMutation = useMutation({
    mutationFn: async (data: ScanConfigForm) => {
      const response = await apiRequest("POST", "/api/scans", {
        targetUrl: data.targetUrl,
        scanConfig: {
          depth: data.scanDepth,
          rate: data.requestRate,
          authentication: data.enableAuth ? {
            sessionCookie: data.sessionCookie,
            authHeader: data.authHeader
          } : null,
          categories: data.vulnerabilityCategories
        }
      });
      return response.json();
    },
    onSuccess: (scan) => {
      toast({
        title: "Scan Started",
        description: `Vulnerability scan initiated for ${scan.targetUrl}`
      });
      onScanStart(scan);
    },
    onError: (error) => {
      toast({
        title: "Scan Failed",
        description: error.message,
        variant: "destructive"
      });
    }
  });

  const onSubmit = (data: ScanConfigForm) => {
    startScanMutation.mutate({
      ...data,
      vulnerabilityCategories: selectedCategories
    });
  };

  const vulnerabilityOptions = [
    { id: "sql_injection", label: "SQL Injection" },
    { id: "xss", label: "XSS" },
    { id: "csrf", label: "CSRF" },
    { id: "idor", label: "IDOR" },
    { id: "command_injection", label: "RCE" },
    { id: "lfi", label: "Path Traversal" }
  ];

  return (
    <Card className="mb-6">
      <CardHeader className="border-b border-gray-200">
        <CardTitle className="flex items-center">
          <Crosshair className="text-primary mr-2" />
          Target Configuration
        </CardTitle>
        <CardDescription>
          Configure your scan parameters and authentication settings
        </CardDescription>
      </CardHeader>
      
      <CardContent className="p-6">
        <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-6">
          {/* Target URL */}
          <div>
            <Label htmlFor="targetUrl" className="text-sm font-medium text-gray-700 mb-2 block">
              Target URL *
            </Label>
            <div className="relative">
              <Input
                id="targetUrl"
                placeholder="https://example.com"
                {...form.register("targetUrl")}
                className="pr-10"
              />
              <button type="button" className="absolute right-2 top-2 p-1 text-gray-400 hover:text-gray-600">
                <Info className="h-4 w-4" />
              </button>
            </div>
            {form.formState.errors.targetUrl && (
              <p className="text-xs text-red-600 mt-1">{form.formState.errors.targetUrl.message}</p>
            )}
            <p className="text-xs text-gray-500 mt-1">Must be a valid URL you're authorized to scan</p>
          </div>

          {/* Scan Configuration Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <Label className="text-sm font-medium text-gray-700 mb-2 block">Scan Depth</Label>
              <Select defaultValue="standard" onValueChange={(value) => form.setValue("scanDepth", value)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="quick">Quick Scan (50+ checks)</SelectItem>
                  <SelectItem value="standard">Standard Scan (150+ checks)</SelectItem>
                  <SelectItem value="deep">Deep Scan (300+ checks)</SelectItem>
                  <SelectItem value="comprehensive">Comprehensive (500+ checks)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            
            <div>
              <Label className="text-sm font-medium text-gray-700 mb-2 block">Request Rate</Label>
              <Select defaultValue="normal" onValueChange={(value) => form.setValue("requestRate", value)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="conservative">Conservative (1 req/sec)</SelectItem>
                  <SelectItem value="normal">Normal (5 req/sec)</SelectItem>
                  <SelectItem value="aggressive">Aggressive (10 req/sec)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* Authentication Section */}
          <div className="border border-gray-200 rounded-lg p-4">
            <div className="flex items-center justify-between mb-4">
              <Label className="text-sm font-medium text-gray-900">Authentication (Optional)</Label>
              <div className="flex items-center space-x-2">
                <Checkbox
                  id="enableAuth"
                  checked={form.watch("enableAuth")}
                  onCheckedChange={(checked) => form.setValue("enableAuth", !!checked)}
                />
                <Label htmlFor="enableAuth" className="text-sm text-gray-600">Enable</Label>
              </div>
            </div>
            
            <div className={`grid grid-cols-1 md:grid-cols-2 gap-4 ${!form.watch("enableAuth") ? "opacity-50" : ""}`}>
              <div>
                <Label className="block text-xs font-medium text-gray-600 mb-1">Session Cookie</Label>
                <Input
                  placeholder="session_id=abc123..."
                  disabled={!form.watch("enableAuth")}
                  {...form.register("sessionCookie")}
                  className="text-sm"
                />
              </div>
              <div>
                <Label className="block text-xs font-medium text-gray-600 mb-1">Authorization Header</Label>
                <Input
                  placeholder="Bearer token..."
                  disabled={!form.watch("enableAuth")}
                  {...form.register("authHeader")}
                  className="text-sm"
                />
              </div>
            </div>
          </div>

          {/* Vulnerability Categories */}
          <div>
            <Label className="block text-sm font-medium text-gray-700 mb-3">Vulnerability Categories</Label>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
              {vulnerabilityOptions.map((option) => (
                <div key={option.id} className="flex items-center p-3 border border-gray-200 rounded-lg hover:bg-gray-50">
                  <Checkbox
                    id={option.id}
                    checked={selectedCategories.includes(option.id)}
                    onCheckedChange={(checked) => {
                      if (checked) {
                        setSelectedCategories([...selectedCategories, option.id]);
                      } else {
                        setSelectedCategories(selectedCategories.filter(id => id !== option.id));
                      }
                    }}
                    className="mr-2"
                  />
                  <Label htmlFor={option.id} className="text-sm cursor-pointer">{option.label}</Label>
                </div>
              ))}
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex items-center justify-between pt-4 border-t border-gray-200">
            <div className="flex items-center space-x-2 text-sm text-gray-500">
              <Info className="h-4 w-4" />
              <span>Scan will respect robots.txt and rate limits</span>
            </div>
            <div className="flex items-center space-x-3">
              <Button type="button" variant="outline">
                <Save className="mr-2 h-4 w-4" />
                Save Config
              </Button>
              <Button 
                type="submit" 
                disabled={startScanMutation.isPending}
                className="bg-primary hover:bg-blue-700"
              >
                <Play className="mr-2 h-4 w-4" />
                {startScanMutation.isPending ? "Starting..." : "Start Scan"}
              </Button>
            </div>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
