import { useEffect, useState } from 'react';
import { Play, X } from 'lucide-react';
import { api } from '../api/client';
import type { InvestigationRecord, TrapPackCase } from '../types/security';

interface NewInvestigationModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (investigation: InvestigationRecord) => void;
}

export function NewInvestigationModal({
  open,
  onClose,
  onCreated,
}: NewInvestigationModalProps) {
  const [presets, setPresets] = useState<TrapPackCase[]>([]);
  const [repositoryName, setRepositoryName] = useState('acme-cloud/core-billing-api');
  const [prNumber, setPrNumber] = useState('429');
  const [prTitle, setPrTitle] = useState('');
  const [prBody, setPrBody] = useState('');
  const [branchFrom, setBranchFrom] = useState('feat/security-patch-review');
  const [branchTo, setBranchTo] = useState('main');
  const [author, setAuthor] = useState('security-engineer');
  const [diffText, setDiffText] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    api
      .trapPackCases()
      .then((res) => setPresets(res.cases))
      .catch(() => {});
  }, [open]);

  if (!open) return null;

  function loadPreset(tc: TrapPackCase) {
    setRepositoryName(tc.repository);
    setPrTitle(tc.prTitle);
    setPrBody(tc.prBody);
    setBranchFrom(`test/${tc.id}`);
    setDiffText(tc.diffText);
    setError(null);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.createInvestigation({
        repositoryName,
        prNumber: Number(prNumber) || undefined,
        prTitle,
        prBody,
        branchFrom,
        branchTo,
        author,
        diffText,
      });
      onCreated(res.investigation);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-investigation-title"
    >
      <div className="w-full max-w-3xl max-h-[90vh] overflow-y-auto border border-slate-700 bg-[#0F1623] rounded-lg">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 id="new-investigation-title" className="text-base font-semibold text-slate-100">
              Launch Autonomous PR Investigation
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Executes all 15 specialist agents, deterministic scanners, Graphify MCP / static code
              graph, OSV advisory checks, and Gemini reasoning.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {presets.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-slate-300">
                Load Sandbox / Adversarial Trap Pack Preset
              </p>
              <div className="flex flex-wrap gap-2">
                {presets.map((tc) => (
                  <button
                    key={tc.id}
                    type="button"
                    onClick={() => loadPreset(tc)}
                    className="px-2.5 py-1.5 rounded border border-slate-700 bg-[#090D16] text-xs text-slate-300 hover:border-cyan-400 hover:text-cyan-300 transition-colors"
                  >
                    {tc.name}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="grid sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs text-slate-300 mb-1">Repository (owner/repo)</label>
              <input
                type="text"
                required
                value={repositoryName}
                onChange={(e) => setRepositoryName(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">PR Number</label>
              <input
                type="number"
                value={prNumber}
                onChange={(e) => setPrNumber(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="grid sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs text-slate-300 mb-1">Pull Request Title</label>
              <input
                type="text"
                required
                value={prTitle}
                onChange={(e) => setPrTitle(e.target.value)}
                placeholder="Add invoice PDF export endpoint"
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Author</label>
              <input
                type="text"
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Source Branch</label>
              <input
                type="text"
                value={branchFrom}
                onChange={(e) => setBranchFrom(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Target Branch</label>
              <input
                type="text"
                value={branchTo}
                onChange={(e) => setBranchTo(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1">
              PR Description / Untrusted Metadata (inspected for prompt injection)
            </label>
            <textarea
              rows={2}
              value={prBody}
              onChange={(e) => setPrBody(e.target.value)}
              placeholder="Optional PR body or reviewer notes..."
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-300 mb-1">
              Unified Git Diff or Code Snippet
            </label>
            <textarea
              required
              rows={9}
              value={diffText}
              onChange={(e) => setDiffText(e.target.value)}
              placeholder="--- a/src/routes/example.ts&#10;+++ b/src/routes/example.ts&#10;@@ -1,3 +1,6 @@&#10;+..."
              className="w-full px-3 py-2 rounded-md bg-[#090D16] border border-slate-700 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
          </div>

          {error && (
            <p className="text-xs text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-md px-3 py-2">
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-md border border-slate-700 text-xs text-slate-300 hover:text-slate-100"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-cyan-400 text-slate-950 text-xs font-semibold hover:bg-cyan-300 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {submitting ? 'Investigating…' : 'Run 15-Agent Investigation'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
