import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import type { User } from '@supabase/supabase-js';
import { useServerFn } from '@tanstack/react-start';
import { supabase } from '@/integrations/supabase/client';
import { listReports, removeReport, saveReport } from '@/lib/scan.functions';
import type { Report } from '@/lib/scam-analysis';

const LOCAL_AUTH_KEY = 'ai-scam-shield:local-auth';
const LOCAL_REPORTS_KEY = 'ai-scam-shield:local-reports';

export function isLocalOrigin() {
  return typeof window !== 'undefined' && ['localhost', '127.0.0.1', '[::1]'].includes(window.location.hostname);
}

export function hasSupabaseConfig() {
  return Boolean(import.meta.env['VITE_SUPABASE_URL'] && import.meta.env['VITE_SUPABASE_PUBLISHABLE_KEY']);
}

export function canUseLocalWorkspace() {
  return isLocalOrigin() || !hasSupabaseConfig();
}

function readLocalReports(): Report[] {
  try {
    const raw = localStorage.getItem(LOCAL_REPORTS_KEY);
    return raw ? (JSON.parse(raw) as Report[]) : [];
  } catch {
    return [];
  }
}

function writeLocalReports(items: Report[]) {
  try {
    localStorage.setItem(LOCAL_REPORTS_KEY, JSON.stringify(items.slice(0, 100)));
  } catch { /* Ignore storage quota errors in restricted browsers. */ }
}

const LOCAL_USER = { id: 'local-workspace', email: 'local@workspace' } as User;

const ShieldContext = createContext<{
  user: User | null;
  isLocalSession: boolean;
  reports: Report[];
  result: Report | null;
  setResult: (r: Report | null) => void;
  addReport: (r: Report) => void;
  refresh: () => Promise<void>;
  removeLocal: (id: string) => void;
  signInLocal: () => void;
  signOutUser: () => Promise<void>;
  saveReportToWorkspace: (r: Report) => Promise<Report>;
  deleteReportFromWorkspace: (r: Report) => Promise<void>;
  authReady: boolean;
}>({
  user: null,
  isLocalSession: false,
  reports: [],
  result: null,
  setResult: () => {},
  addReport: () => {},
  refresh: async () => {},
  removeLocal: () => {},
  signInLocal: () => {},
  signOutUser: async () => {},
  saveReportToWorkspace: async r => r,
  deleteReportFromWorkspace: async () => {},
  authReady: false,
});

export function ShieldProvider({ children }: { children: ReactNode }) {
  const [supabaseUser, setSupabaseUser] = useState<User | null>(null);
  const [localSignedIn, setLocalSignedIn] = useState(false);
  const [authReady, setReady] = useState(false);
  const [reports, setReports] = useState<Report[]>([]);
  const [result, setResult] = useState<Report | null>(null);
  const fetchReports = useServerFn(listReports);
  const persistCloud = useServerFn(saveReport);
  const removeCloud = useServerFn(removeReport);

  const isLocalSession = !supabaseUser && localSignedIn;
  const user = supabaseUser ?? (localSignedIn ? LOCAL_USER : null);

  async function refresh() {
    if (isLocalSession) {
      setReports(readLocalReports());
      return;
    }
    if (!hasSupabaseConfig()) return;
    try {
      setReports(await fetchReports());
    } catch { /* The history page provides a retry action. */ }
  }

  useEffect(() => {
    const hasLocalAuth = canUseLocalWorkspace() && (() => {
      try { return localStorage.getItem(LOCAL_AUTH_KEY) === '1'; } catch { return false; }
    })();
    if (hasLocalAuth) setLocalSignedIn(true);

    if (!hasSupabaseConfig()) {
      setReady(true);
      return undefined;
    }

    try {
      void supabase.auth.getUser().then(({ data }) => {
        setSupabaseUser(data.user);
        setReady(true);
      }).catch(() => {
        setReady(true);
      });
      const { data } = supabase.auth.onAuthStateChange((event, session) => {
        if (event === 'SIGNED_IN' || event === 'SIGNED_OUT' || event === 'USER_UPDATED') {
          setSupabaseUser(session?.user || null);
          if (event === 'SIGNED_OUT') {
            setReports([]);
            setResult(null);
          }
        }
      });
      return () => data.subscription.unsubscribe();
    } catch {
      setReady(true);
      return undefined;
    }
  }, []);

  useEffect(() => {
    if (supabaseUser || localSignedIn) void refresh();
  }, [supabaseUser?.id, localSignedIn]);

  function signInLocal() {
    try { localStorage.setItem(LOCAL_AUTH_KEY, '1'); } catch { /* Ignore storage errors. */ }
    setLocalSignedIn(true);
    const saved = readLocalReports();
    setReports(prev => {
      const merged = [...prev];
      for (const item of saved) {
        if (!merged.some(r => r.id === item.id)) merged.push(item);
      }
      return merged;
    });
  }

  async function signOutUser() {
    if (isLocalSession || !hasSupabaseConfig()) {
      try { localStorage.removeItem(LOCAL_AUTH_KEY); } catch { /* Ignore storage errors. */ }
      setLocalSignedIn(false);
      setReports([]);
      setResult(null);
      return;
    }
    await supabase.auth.signOut();
  }

  async function saveReportToWorkspace(report: Report): Promise<Report> {
    const savedReport = { ...report, saved: true };
    if (isLocalSession) {
      const next = [savedReport, ...readLocalReports().filter(x => x.id !== savedReport.id)];
      writeLocalReports(next);
      setReports(prev => [savedReport, ...prev.filter(x => x.id !== savedReport.id)]);
      return savedReport;
    }
    await persistCloud({ data: report });
    return savedReport;
  }

  async function deleteReportFromWorkspace(report: Report): Promise<void> {
    if (report.saved) {
      if (isLocalSession) {
        const next = readLocalReports().filter(x => x.id !== report.id);
        writeLocalReports(next);
      } else {
        await removeCloud({ data: report.id });
      }
    }
    setReports(prev => prev.filter(x => x.id !== report.id));
    setResult(null);
  }

  return (
    <ShieldContext.Provider
      value={{
        user,
        isLocalSession,
        reports,
        result,
        setResult,
        addReport: r => setReports(prev => [r, ...prev.filter(x => x.id !== r.id)]),
        refresh,
        removeLocal: id => setReports(prev => prev.filter(x => x.id !== id)),
        signInLocal,
        signOutUser,
        saveReportToWorkspace,
        deleteReportFromWorkspace,
        authReady,
      }}
    >
      {children}
    </ShieldContext.Provider>
  );
}
export function useShield() { return useContext(ShieldContext); }
