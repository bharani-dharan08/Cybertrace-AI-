import { ArrowRight, FileCheck2, Lock, Scale, ShieldAlert } from 'lucide-react';

interface AuthGateProps {
  onGoogleSignIn: () => void;
  onEnterDemo: () => void;
  authLoading: boolean;
  authError: string | null;
}

export function AuthGate({ onGoogleSignIn, onEnterDemo, authLoading, authError }: AuthGateProps) {
  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      <header className="border-b border-[#1a263b] bg-[#090f1d] px-6 py-4">
        <div className="max-w-6xl mx-auto flex items-center justify-between gap-8">
          <span className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0">
            CYBERTRACE AI
          </span>
          <span className="text-xs text-slate-400 whitespace-nowrap hidden sm:inline">
            TN Police Hackathon Prototype · Synthetic Data Only
          </span>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center p-6 lg:p-12">
        <div className="max-w-5xl w-full grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-7 flex flex-col justify-center space-y-6">
            <div className="space-y-3">
              <p className="text-xs font-medium tracking-wide text-cyan-400">
                Evidence-Driven Cybercrime Investigation Workstation
              </p>
              <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight">
                Trace indicators, verify custody, and review facts before forming conclusions.
              </h1>
              <p className="text-base text-slate-300 max-w-xl leading-relaxed">
                Built for structured triage of synthetic cybercrime complaints in Tamil and English.
                Hashes, timestamps, normalization, and transaction arithmetic execute deterministically;
                server-side Gemini assists strictly with grounded language understanding.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-5 pt-2 border-t border-[#1a263b]">
              <div className="space-y-1.5">
                <FileCheck2 className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">SHA-256 Vault</h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Immutable evidence digests with one-click integrity re-verification and audit trail.
                </p>
              </div>
              <div className="space-y-1.5">
                <Scale className="w-4 h-4 text-violet-400" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">Fact Separation</h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Every report isolates verified evidence citations, tentative hypotheses, and open gaps.
                </p>
              </div>
              <div className="space-y-1.5">
                <ShieldAlert className="w-4 h-4 text-amber-400" aria-hidden="true" />
                <h2 className="text-sm font-semibold text-white">Safe Prototype</h2>
                <p className="text-xs text-slate-400 leading-relaxed">
                  No live police systems, no surveillance, no suspect guilt inference. Synthetic cases only.
                </p>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5 flex flex-col justify-center">
            <div className="bg-[#0d1424] border border-[#1f2e47] rounded-xl p-6 sm:p-8 space-y-6">
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-slate-300 text-sm font-medium">
                  <Lock className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                  <span>Protected Case Storage</span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Cloud Firestore rejects unauthenticated access to protected cases. Sign in with Google
                  to save persistent records under your account, or explore the pre-loaded synthetic demo workspace.
                </p>
              </div>

              {authError && (
                <div
                  role="alert"
                  className="text-xs text-rose-300 bg-rose-950/50 border border-rose-500/30 rounded-lg p-3 leading-relaxed"
                >
                  {authError}
                </div>
              )}

              <div className="space-y-3">
                <button
                  type="button"
                  onClick={onGoogleSignIn}
                  disabled={authLoading}
                  className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-semibold text-sm transition-colors flex items-center justify-center gap-2 cursor-pointer"
                >
                  {authLoading ? 'Signing in...' : 'Sign in with Google (Cloud Firestore)'}
                  <ArrowRight className="w-4 h-4" aria-hidden="true" />
                </button>

                <div className="relative flex items-center py-1">
                  <div className="flex-grow border-t border-[#1f2e47]" />
                  <span className="shrink-0 mx-3 text-xs text-slate-400">or evaluate offline</span>
                  <div className="flex-grow border-t border-[#1f2e47]" />
                </div>

                <button
                  type="button"
                  onClick={onEnterDemo}
                  className="w-full py-2.5 px-4 rounded-lg bg-[#141f36] hover:bg-[#1b2a47] border border-[#283b5c] text-slate-100 font-medium text-sm transition-colors cursor-pointer"
                >
                  Open Synthetic Demo Mode (4 Cases)
                </button>
              </div>

              <p className="text-[11px] text-slate-400 leading-relaxed border-t border-[#1a263b] pt-4">
                Demo mode stores changes in browser local storage so edits persist across refreshes without
                touching protected Cloud Firestore collections.
              </p>
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}
