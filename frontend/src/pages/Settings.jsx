import React, { useState, useEffect } from 'react';
import {
  Settings as SettingsIcon,
  CheckCircle2,
  Cpu,
  HardDrive,
  Activity,
  Save,
  RefreshCw,
  Sliders,
  Shield,
  Server,
  Network,
  Zap,
} from 'lucide-react';
import api from '../services/api';
import { settingsService } from '../services/settings';
import { neonService } from '../services/neon';

export const Settings = () => {
  // Real detection threshold states
  const [layer1Threshold, setLayer1Threshold] = useState(0.85);
  const [layer2Threshold, setLayer2Threshold] = useState(0.78);
  const [autoQuarantineEnabled, setAutoQuarantineEnabled] = useState(true);

  // Live system health & host diagnostics state (never assume healthy before fetch succeeds)
  const [healthData, setHealthData] = useState({
    status: 'unknown',
    components: {
      database: 'checking',
      database_storage: 'checking',
      model_manager: 'checking',
      live_monitor: 'checking',
    },
    host: {
      os: '-',
      architecture: '-',
      active_interface: '-',
      packets_captured: 0,
      flows_processed: 0,
      uptime_seconds: 0,
      cpu_percent: 0,
      memory_used_gb: 0,
      memory_total_gb: 0,
    },
  });

  const [savedSuccess, setSavedSuccess] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const [healthError, setHealthError] = useState(null);
  const [saving, setSaving] = useState(false);
  const [refreshingHealth, setRefreshingHealth] = useState(false);

  // Load initial settings & health from backend
  const loadInitialData = async () => {
    try {
      setRefreshingHealth(true);
      setHealthError(null);
      const [settingsRes, healthRes] = await Promise.allSettled([
        settingsService.getSettings(),
        api.get('/health'),
      ]);

      if (settingsRes.status === 'fulfilled' && settingsRes.value) {
        const s = settingsRes.value;
        if (s.layer1_threshold !== undefined) setLayer1Threshold(s.layer1_threshold);
        if (s.layer2_threshold !== undefined) setLayer2Threshold(s.layer2_threshold);
        if (s.auto_quarantine !== undefined) setAutoQuarantineEnabled(s.auto_quarantine);
      }

      if (healthRes.status === 'fulfilled' && healthRes.value?.data) {
        setHealthData(healthRes.value.data);
      } else {
        setHealthError('Unable to reach backend health endpoint.');
        setHealthData((prev) => ({
          ...prev,
          status: 'unavailable',
          components: {
            database: 'unavailable',
            database_storage: 'unavailable',
            model_manager: 'unavailable',
            live_monitor: 'unavailable',
          },
        }));
      }
    } catch (err) {
      setHealthError(err?.message || 'Failed to load settings or health status.');
      setHealthData((prev) => ({
        ...prev,
        status: 'unavailable',
        components: {
          database: 'unavailable',
          database_storage: 'unavailable',
          model_manager: 'unavailable',
          live_monitor: 'unavailable',
        },
      }));
    } finally {
      setRefreshingHealth(false);
    }
  };

  useEffect(() => {
    loadInitialData();
  }, []);

  // Save real settings to backend API
  const handleSaveSettings = async () => {
    setSaving(true);
    setSavedSuccess(false);
    setSaveError(null);
    try {
      const updated = await settingsService.updateSettings({
        layer1_threshold: layer1Threshold,
        layer2_threshold: layer2Threshold,
        auto_quarantine: autoQuarantineEnabled,
      });
      if (updated?.layer1_threshold !== undefined) setLayer1Threshold(updated.layer1_threshold);
      if (updated?.layer2_threshold !== undefined) setLayer2Threshold(updated.layer2_threshold);
      if (updated?.auto_quarantine !== undefined) setAutoQuarantineEnabled(updated.auto_quarantine);
      setSavedSuccess(true);
      setTimeout(() => setSavedSuccess(false), 3000);
    } catch (err) {
      console.error('Failed to update settings:', err);
      const errMsg = err?.response?.data?.detail || err?.message || 'Failed to save settings to backend.';
      setSaveError(errMsg);
    } finally {
      setSaving(false);
    }
  };

  const host = healthData.host || {};

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-12 font-sans">
      {/* Top Header Banner */}
      <div className="bg-white rounded-2xl p-6 border border-[#e2eaf4] shadow-xs flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center text-blue-600 shrink-0">
            <SettingsIcon className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-[#0a1c3d]">System Settings &amp; Policies</h1>
            <p className="text-xs text-[#687d9a] mt-0.5">
              Tune AI detection sensitivity, automated response policies, and review live hardware diagnostics.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => loadInitialData()}
            className="px-3.5 py-2 rounded-xl border border-[#d5e2f0] hover:bg-[#f0f5fc] text-xs font-semibold text-[#0a1c3d] flex items-center gap-1.5 transition-colors cursor-pointer"
            aria-label="Refresh live health status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshingHealth ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            disabled={saving}
            onClick={handleSaveSettings}
            className="px-4 py-2 bg-[#0066cc] hover:bg-[#0052a3] text-white font-semibold text-xs rounded-xl flex items-center gap-1.5 cursor-pointer shadow-xs transition-colors disabled:opacity-50"
            aria-label="Save settings changes"
          >
            <Save className="w-3.5 h-3.5" />
            <span>{saving ? 'Saving...' : 'Save Changes'}</span>
          </button>
        </div>
      </div>

      {/* Success / Error Notifications */}
      {savedSuccess && (
        <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs font-semibold flex items-center gap-2 shadow-xs transition-all">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
          <span>Configuration saved and propagated to live detection engines.</span>
        </div>
      )}
      {saveError && (
        <div className="p-3.5 rounded-xl bg-red-50 border border-red-200 text-red-800 text-xs font-semibold flex items-center gap-2 shadow-xs transition-all">
          <span>Failed to save configuration: {saveError}</span>
        </div>
      )}
      {healthError && (
        <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-amber-800 text-xs font-semibold">
          Health status unavailable: {healthError}
        </div>
      )}

      {/* Live Health Overview Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-white rounded-2xl p-4 border border-[#e2eaf4] shadow-xs">
          <div className="flex items-center justify-between text-xs text-[#687d9a] mb-1.5">
            <span>Core API Gateway</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-base font-bold text-[#0a1c3d] uppercase font-mono">
            {healthData.status === 'healthy' ? 'Operational' : healthData.status === 'unknown' ? 'Checking...' : healthData.status}
          </div>
          <div className="text-[11px] text-emerald-600 font-medium mt-0.5">Services Status</div>
        </div>

        <div className="bg-white rounded-2xl p-4 border border-[#e2eaf4] shadow-xs">
          <div className="flex items-center justify-between text-xs text-[#687d9a] mb-1.5">
            <span>Database Cluster</span>
            <HardDrive className="w-4 h-4 text-blue-600" />
          </div>
          <div className="text-base font-bold text-[#0a1c3d] uppercase font-mono">
            {healthData.components?.database === 'online' ? 'Connected' : (healthData.components?.database || 'Unknown')}
          </div>
          <div className="text-[11px] text-blue-600 font-medium mt-0.5">
            {healthData.components?.database_storage === 'postgresql'
              ? 'Neon PostgreSQL Primary'
              : (healthData.components?.database_storage || 'Storage Checking')}
          </div>
        </div>

        <div className="bg-white rounded-2xl p-4 border border-[#e2eaf4] shadow-xs">
          <div className="flex items-center justify-between text-xs text-[#687d9a] mb-1.5">
            <span>AI Detection Models</span>
            <Cpu className="w-4 h-4 text-purple-600" />
          </div>
          <div className="text-base font-bold text-[#0a1c3d] uppercase font-mono">
            {healthData.components?.model_manager === 'online' ? 'Loaded' : (healthData.components?.model_manager || 'Unknown')}
          </div>
          <div className="text-[11px] text-purple-600 font-medium mt-0.5">XGBoost &amp; Heuristics</div>
        </div>

        <div className="bg-white rounded-2xl p-4 border border-[#e2eaf4] shadow-xs">
          <div className="flex items-center justify-between text-xs text-[#687d9a] mb-1.5">
            <span>Live Packet Sniffer</span>
            <Activity className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-base font-bold text-[#0a1c3d] uppercase font-mono">
            {healthData.components?.live_monitor === 'running' ? 'Active' : healthData.components?.live_monitor === 'stopped' ? 'Standby' : (healthData.components?.live_monitor || 'Unknown')}
          </div>
          <div className="text-[11px] text-emerald-600 font-medium mt-0.5">Packet Ingress State</div>
        </div>
      </div>

      {/* Main Settings Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Card 1: Detection Sensitivity & Policy */}
        <div className="bg-white rounded-2xl border border-[#e2eaf4] p-6 shadow-xs space-y-6">
          <div className="flex items-center gap-2.5 pb-4 border-b border-[#e2eaf4]">
            <Sliders className="w-4 h-4 text-blue-600" />
            <h2 className="text-sm font-bold text-[#0a1c3d]">Detection Sensitivity &amp; Policies</h2>
          </div>

          <div className="space-y-5">
            {/* External Slider */}
            <div className="p-4 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
              <div className="flex items-center justify-between mb-2">
                <div>
                  <span className="text-xs font-bold text-[#0a1c3d] block">
                    External Threat Threshold (Layer 1)
                  </span>
                  <span className="text-[11px] text-[#687d9a]">
                    Minimum model confidence required to trigger pre-firewall IP blocking.
                  </span>
                </div>
                <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-blue-100 text-blue-700">
                  {(layer1Threshold * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0.5"
                max="0.99"
                step="0.01"
                value={layer1Threshold}
                onChange={(e) => setLayer1Threshold(Number(e.target.value))}
                className="w-full accent-blue-600 cursor-pointer"
                aria-label="External Threat Threshold Slider"
              />
              <div className="flex justify-between text-[10px] text-[#94a3b8] mt-1 font-mono">
                <span>50% (High Sensitivity)</span>
                <span>99% (Strict / Low False Positives)</span>
              </div>
            </div>

            {/* Internal Slider */}
            <div className="p-4 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
              <div className="flex items-center justify-between mb-2">
                <div>
                  <span className="text-xs font-bold text-[#0a1c3d] block">
                    Internal Anomaly Threshold (Layer 2)
                  </span>
                  <span className="text-[11px] text-[#687d9a]">
                    Sensitivity for detecting unusual host-to-host lateral movement or port scanning.
                  </span>
                </div>
                <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-purple-100 text-purple-700">
                  {(layer2Threshold * 100).toFixed(0)}%
                </span>
              </div>
              <input
                type="range"
                min="0.5"
                max="0.99"
                step="0.01"
                value={layer2Threshold}
                onChange={(e) => setLayer2Threshold(Number(e.target.value))}
                className="w-full accent-purple-600 cursor-pointer"
                aria-label="Internal Anomaly Threshold Slider"
              />
              <div className="flex justify-between text-[10px] text-[#94a3b8] mt-1 font-mono">
                <span>50% (Permissive)</span>
                <span>99% (Strict)</span>
              </div>
            </div>

            {/* Auto Quarantine Toggle */}
            <div className="flex items-center justify-between p-4 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
              <div className="pr-4">
                <span className="text-xs font-bold text-[#0a1c3d] block">
                  Autonomous Device Quarantine
                </span>
                <span className="text-[11px] text-[#687d9a]">
                  Automatically isolate compromised devices when high-confidence lateral threats are detected.
                </span>
              </div>
              <label className="relative inline-flex items-center cursor-pointer shrink-0" aria-label="Toggle Autonomous Device Quarantine">
                <input
                  type="checkbox"
                  checked={autoQuarantineEnabled}
                  onChange={(e) => setAutoQuarantineEnabled(e.target.checked)}
                  className="sr-only peer"
                />
                <div className="w-10 h-5.5 bg-slate-200 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-4.5 after:w-4.5 after:transition-all peer-checked:bg-[#0066cc]"></div>
              </label>
            </div>
          </div>
        </div>

        {/* Card 2: Real System & Telemetry Diagnostics (Cleaned up, no fake dropdowns) */}
        <div className="bg-white rounded-2xl border border-[#e2eaf4] p-6 shadow-xs space-y-6">
          <div className="flex items-center gap-2.5 pb-4 border-b border-[#e2eaf4]">
            <Server className="w-4 h-4 text-emerald-600" />
            <h2 className="text-sm font-bold text-[#0a1c3d]">Hardware &amp; Sensor Telemetry</h2>
          </div>

          <div className="space-y-4">
            {/* Active Physical Interface */}
            <div className="p-4 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
              <div className="flex items-center gap-2.5 mb-1.5">
                <Network className="w-4 h-4 text-blue-600" />
                <span className="text-xs font-bold text-[#0a1c3d]">Active Network Interface</span>
              </div>
              <div className="text-xs font-mono font-semibold text-[#0a1c3d] break-all bg-white px-3 py-2 rounded-lg border border-[#e2eaf4]">
                {host.active_interface || 'Auto-Detected Npcap Physical NIC'}
              </div>
              <span className="text-[10px] text-[#687d9a] mt-1.5 block">
                Bound directly to the physical packet sniffing pipeline for real-time traffic analysis.
              </span>
            </div>

            {/* Operating Environment */}
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
                <span className="text-[11px] text-[#687d9a] block font-medium">Host Operating System</span>
                <span className="text-xs font-bold text-[#0a1c3d] font-mono mt-0.5 block">
                  {host.os || 'Windows'}
                </span>
              </div>
              <div className="p-3 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
                <span className="text-[11px] text-[#687d9a] block font-medium">Architecture</span>
                <span className="text-xs font-bold text-[#0a1c3d] font-mono mt-0.5 block">
                  {host.architecture || 'x86_64'}
                </span>
              </div>
            </div>

            {/* Live Packet Ingress & CPU Metrics */}
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
                <span className="text-[11px] text-[#687d9a] block font-medium">Ingress Packets Captured</span>
                <span className="text-sm font-bold text-[#0066cc] font-mono mt-0.5 block">
                  {Number(host.packets_captured || 0).toLocaleString()}
                </span>
              </div>
              <div className="p-3 rounded-xl border border-[#e2eaf4] bg-[#f8fafc]">
                <span className="text-[11px] text-[#687d9a] block font-medium">Host CPU Utilization</span>
                <span className="text-sm font-bold text-emerald-600 font-mono mt-0.5 block">
                  {host.cpu_percent !== undefined ? `${host.cpu_percent}%` : 'Normal'}
                </span>
              </div>
            </div>

            {/* Security Architecture Badge */}
            <div className="p-3 rounded-xl bg-blue-50/60 border border-blue-200/60 flex items-start gap-2.5">
              <Shield className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
              <div className="text-[11px] text-blue-900 leading-relaxed">
                <strong>Zero-Trust Configuration:</strong> Master API credentials and firewall secrets remain isolated in server environment variables to protect against browser inspection leaks.
              </div>
            </div>

            {/* Neon Cloud Primitives Summary */}
            <div className="p-3 rounded-xl border border-[#e2eaf4] bg-[#f8fafc] space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-[#0a1c3d]">Neon Cloud Branch</span>
                <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                  {healthData?.components?.neon_branch || 'unconfigured'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-[11px]">
                <div className="text-[#687d9a]">
                  Postgres: <span className="font-semibold text-[#0a1c3d]">{healthData?.components?.postgres || 'offline'}</span>
                </div>
                <div className="text-[#687d9a]">
                  Functions: <span className="font-semibold text-[#0a1c3d]">{healthData?.components?.neon_functions || 'unconfigured'}</span>
                </div>
                <div className="text-[#687d9a]">
                  Auth Client: <span className="font-semibold text-[#0a1c3d]">{neonService.isAuthConfigured() ? 'ready' : (healthData?.components?.neon_auth || 'unconfigured')}</span>
                </div>
                <div className="text-[#687d9a]">
                  Realtime: <span className="font-semibold text-[#0a1c3d]">{neonService.isRealtimeConfigured() ? 'ready' : (healthData?.components?.neon_realtime || 'unconfigured')}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Save Bar */}
      <div className="bg-white rounded-2xl p-4 border border-[#e2eaf4] shadow-xs flex items-center justify-between">
        <span className="text-xs text-[#687d9a]">
          Saved threshold changes propagate immediately across live detection models without requiring a server reboot.
        </span>
        <button
          disabled={saving}
          onClick={handleSaveSettings}
          className="px-5 py-2.5 bg-[#0066cc] hover:bg-[#0052a3] text-white font-semibold text-xs rounded-xl flex items-center gap-1.5 cursor-pointer shadow-xs transition-colors disabled:opacity-50"
        >
          <Save className="w-3.5 h-3.5" />
          <span>{saving ? 'Saving Changes...' : 'Save Settings'}</span>
        </button>
      </div>
    </div>
  );
};

export default Settings;
