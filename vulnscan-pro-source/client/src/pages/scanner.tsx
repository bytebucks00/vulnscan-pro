import { useState } from "react";
import { Shield, Bell } from "lucide-react";
import ScannerConfig from "@/components/ScannerConfig";
import LiveScanProgress from "@/components/LiveScanProgress";
import RealTimeLogs from "@/components/RealTimeLogs";
import VulnerabilityTable from "@/components/VulnerabilityTable";
import VulnerabilityModal from "@/components/VulnerabilityModal";
import { Vulnerability } from "@shared/schema";

export default function Scanner() {
  const [selectedVulnerability, setSelectedVulnerability] = useState<Vulnerability | null>(null);
  const [currentScan, setCurrentScan] = useState<any>(null);

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header */}
      <header className="bg-white shadow-sm border-b border-gray-200 sticky top-0 z-40">
        <div className="px-6 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              <div className="flex items-center space-x-3">
                <div className="w-8 h-8 bg-primary rounded-lg flex items-center justify-center">
                  <Shield className="text-white text-lg" />
                </div>
                <div>
                  <h1 className="text-xl font-semibold text-gray-900">VulnScan Pro</h1>
                  <p className="text-xs text-gray-500">Professional Vulnerability Scanner</p>
                </div>
              </div>
            </div>
            
            <div className="flex items-center space-x-4">
              <div className="flex items-center space-x-2 bg-yellow-50 border border-yellow-200 rounded-lg px-3 py-2">
                <i className="fas fa-exclamation-triangle text-yellow-600 text-sm"></i>
                <span className="text-sm font-medium text-yellow-800">Authorized Use Only</span>
              </div>
              
              <div className="flex items-center space-x-3">
                <button className="p-2 text-gray-400 hover:text-gray-600 rounded-lg hover:bg-gray-100">
                  <Bell className="text-lg" />
                </button>
                <div className="flex items-center space-x-2">
                  <img 
                    src="https://images.unsplash.com/photo-1472099645785-5658abf4ff4e?ixlib=rb-4.0.3&ixid=MnwxMjA3fDB8MHxwaG90by1wYWdlfHx8fGVufDB8fHx8&auto=format&fit=crop&w=32&h=32" 
                    alt="User profile" 
                    className="w-8 h-8 rounded-full object-cover"
                  />
                  <span className="text-sm font-medium text-gray-700">Security Analyst</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </header>

      <div className="flex h-screen pt-16">
        {/* Sidebar */}
        <aside className="w-64 bg-white shadow-sm border-r border-gray-200 flex flex-col">
          <nav className="flex-1 px-4 py-6 space-y-2">
            <a href="#" className="flex items-center space-x-3 px-3 py-2 rounded-lg bg-primary text-white font-medium">
              <i className="fas fa-search w-5"></i>
              <span>Scanner</span>
            </a>
            <a href="#" className="flex items-center space-x-3 px-3 py-2 rounded-lg text-gray-600 hover:bg-gray-100 hover:text-gray-900">
              <i className="fas fa-bug w-5"></i>
              <span>Vulnerabilities</span>
            </a>
            <a href="#" className="flex items-center space-x-3 px-3 py-2 rounded-lg text-gray-600 hover:bg-gray-100 hover:text-gray-900">
              <i className="fas fa-file-alt w-5"></i>
              <span>Reports</span>
            </a>
            <a href="#" className="flex items-center space-x-3 px-3 py-2 rounded-lg text-gray-600 hover:bg-gray-100 hover:text-gray-900">
              <i className="fas fa-history w-5"></i>
              <span>Scan History</span>
            </a>
            <a href="#" className="flex items-center space-x-3 px-3 py-2 rounded-lg text-gray-600 hover:bg-gray-100 hover:text-gray-900">
              <i className="fas fa-cog w-5"></i>
              <span>Settings</span>
            </a>
          </nav>
          
          {/* Current Scan Status */}
          {currentScan && (
            <div className="p-4 border-t border-gray-200 bg-gray-50">
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-medium text-gray-700">Current Scan</span>
                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800">
                    <div className="w-2 h-2 bg-green-400 rounded-full mr-1 animate-pulse"></div>
                    Running
                  </span>
                </div>
                <div className="space-y-2">
                  <div className="text-xs text-gray-600 font-mono">{currentScan.targetUrl}</div>
                  <div className="w-full bg-gray-200 rounded-full h-2">
                    <div 
                      className="bg-primary h-2 rounded-full transition-all duration-300" 
                      style={{ width: `${currentScan.progress || 0}%` }}
                    ></div>
                  </div>
                  <div className="flex justify-between text-xs text-gray-500">
                    <span>{currentScan.completed || 0} / {currentScan.total || 0} checks</span>
                    <span>~{currentScan.eta || 0} min left</span>
                  </div>
                </div>
              </div>
            </div>
          )}
        </aside>

        {/* Main Content */}
        <main className="flex-1 overflow-auto">
          <div className="p-6">
            {/* Page Header */}
            <div className="mb-6">
              <h2 className="text-2xl font-semibold text-gray-900 mb-2">Website Vulnerability Scanner</h2>
              <p className="text-gray-600">Comprehensive security assessment with OWASP Top 10+ vulnerability detection</p>
            </div>

            {/* Ethical Warning Banner */}
            <div className="mb-6 bg-red-50 border border-red-200 rounded-xl p-4">
              <div className="flex items-start space-x-3">
                <i className="fas fa-exclamation-circle text-red-500 text-xl mt-0.5"></i>
                <div className="flex-1">
                  <h3 className="text-sm font-semibold text-red-800 mb-1">⚠️ Authorization Required</h3>
                  <p className="text-sm text-red-700 mb-3">Only scan websites you own or have explicit written permission to test. Unauthorized scanning may violate laws and terms of service.</p>
                  <div className="flex items-center space-x-4 text-xs text-red-600">
                    <span>✓ Verify bug bounty scope</span>
                    <span>✓ Check rate limits</span>
                    <span>✓ Follow responsible disclosure</span>
                  </div>
                </div>
              </div>
            </div>

            <ScannerConfig onScanStart={setCurrentScan} />
            <LiveScanProgress currentScan={currentScan} />
            <RealTimeLogs scanId={currentScan?.id} />
            <VulnerabilityTable 
              scanId={currentScan?.id} 
              onViewVulnerability={setSelectedVulnerability}
            />
          </div>
        </main>
      </div>

      {selectedVulnerability && (
        <VulnerabilityModal
          vulnerability={selectedVulnerability}
          onClose={() => setSelectedVulnerability(null)}
        />
      )}
    </div>
  );
}
