import { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import type { IntegrationHealthRecord } from '../types/security';

interface IntegrationsViewProps {
  integrations: IntegrationHealthRecord[];
  onRefresh: () => Promise<void>;
}

export function IntegrationsView({ integrations, onRefresh }: IntegrationsViewProps) {
  const [testingProvider, setTestingProvider] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<
    Record<string, { ok: boolean; message: string; checkedAt: string }>
  >({});

  async function handleTest(provider: string) {
    setTestingProvider(provider);
    try {
      const res = await api.testIntegration(provider);
      setTestResults((prev) => ({
        ...prev,
        [provider]: { ok: res.ok, message: res.message, checkedAt: res.checkedAt },
      }));
      await onRefresh();
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [provider]: {
          ok: false,
          message: err instanceof Error ? err.message : 'Connection test failed.',
          checkedAt: new Date().toISOString(),
        },
      }));
    } finally {
      setTestingProvider(null);
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-50">Integrations Centre</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Real server-side connection health for Gemini, Graphify MCP, Keenable / OSV.dev, GitHub,
          and deterministic scanners. Credentials are managed strictly via server environment
          variables and Settings &gt; Secrets — never exposed to the browser.
        </p>
      </div>

      <div className="grid md:grid-cols-2 gap-4">
        {integrations.map((item) => {
          const test = testResults[item.provider];
          return (
            <div
              key={item.provider}
              className="border border-slate-800 bg-[#0F1623] rounded-lg p-5 flex flex-col justify-between gap-4"
            >
              <div className="space-y-2">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="text-[11px] font-mono text-slate-500">
                      {item.category} · {item.optional ? 'Optional' : 'Core'}
                    </p>
                    <h2 className="text-sm font-semibold text-slate-100 mt-0.5">
                      {item.displayName}
                    </h2>
                  </div>
                  <span
                    className={`text-xs font-mono font-semibold whitespace-nowrap ${
                      item.status === 'connected'
                        ? 'text-emerald-400'
                        : item.status === 'degraded'
                          ? 'text-amber-400'
                          : 'text-slate-400'
                    }`}
                  >
                    {item.status}
                  </span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{item.details}</p>

                {item.endpoint && (
                  <p className="text-[11px] font-mono text-slate-500">
                    Endpoint: {item.endpoint}
                  </p>
                )}

                {item.requiredEnvVars.length > 0 && (
                  <p className="text-[11px] font-mono text-slate-400">
                    Server env vars: {item.requiredEnvVars.join(', ')}
                  </p>
                )}

                {test && (
                  <p
                    className={`text-xs rounded px-3 py-2 border ${
                      test.ok
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                        : 'bg-amber-500/10 border-amber-500/30 text-amber-300'
                    }`}
                  >
                    {test.message}
                  </p>
                )}
              </div>

              <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between gap-3">
                <span className="text-[11px] font-mono text-slate-500">
                  Secrets masked on server
                </span>
                <button
                  type="button"
                  disabled={testingProvider === item.provider}
                  onClick={() => handleTest(item.provider)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 text-xs text-slate-200 hover:border-cyan-400 hover:text-cyan-300 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw
                    className={`w-3 h-3 ${testingProvider === item.provider ? 'animate-spin' : ''}`}
                  />
                  {testingProvider === item.provider ? 'Testing…' : 'Test Connection'}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
