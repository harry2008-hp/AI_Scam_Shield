import { Link, useRouterState } from '@tanstack/react-router';
import { useEffect, useState, type ReactNode } from 'react';
import { ShieldCheck, LayoutDashboard, ScanLine, History, BookOpen, ArrowUpRight, ChevronRight, Bell, Menu, X, LockKeyhole, LogOut, Info, CircleHelp, Phone, Check } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from '@/components/ui/dialog';
import { lovable } from '@/integrations/lovable';
import { LovableMark } from '@lovable.dev/cloud-auth-js/react';
import { canUseLocalWorkspace, hasSupabaseConfig, isLocalOrigin, useShield } from './shield-context';
const navigation = [{ to: '/', label: 'Overview', icon: LayoutDashboard }, { to: '/scan', label: 'Scam Scanner', icon: ScanLine }, { to: '/history', label: 'Scan History', icon: History }, { to: '/awareness', label: 'Awareness Centre', icon: BookOpen }] as const;
export function SignIn({ compact = false }: { compact?: boolean }) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [clientState, setClientState] = useState({ localOrigin: false, localWorkspace: false, cloudConfigured: false });
  const { signInLocal } = useShield();
  useEffect(() => {
    setClientState({
      localOrigin: isLocalOrigin(),
      localWorkspace: canUseLocalWorkspace(),
      cloudConfigured: hasSupabaseConfig(),
    });
  }, []);
  async function signIn(provider: 'google' | 'lovable') {
    if (clientState.localOrigin) {
      setError('Google and Lovable OAuth require Lovable Cloud hosting. Use Local Workspace below when running on localhost.');
      return;
    }
    if (!clientState.cloudConfigured) {
      setError('Cloud OAuth is not configured on this deployment. Use Local Workspace below to save reports in this browser.');
      return;
    }
    setBusy(true); setError('');
    try {
      const result = await lovable.auth.signInWithOAuth(provider, { redirect_uri: window.location.origin });
      if (result.error) setError('Sign-in could not be completed. Please try again.');
      else setOpen(false);
    } catch { setError('Sign-in is unavailable. Please try again.'); } finally { setBusy(false); }
  }
  function handleLocalSignIn() {
    setError('');
    signInLocal();
    setOpen(false);
  }
  const cloudOnlyLabel = clientState.localOrigin || !clientState.cloudConfigured ? ' (Cloud only)' : '';
  return <><Button variant={compact ? 'outline' : 'default'} onClick={() => setOpen(true)} size="sm"><LockKeyhole />{compact ? 'Sign in' : 'Sign in to save scans'}<ChevronRight /></Button><Dialog open={open} onOpenChange={setOpen}><DialogContent className="max-w-sm"><DialogHeader><div className="brand-icon mb-3"><ShieldCheck /></div><DialogTitle>Keep your reports private.</DialogTitle><DialogDescription>Sign in to save risk reports across visits. Your submitted messages are never saved.</DialogDescription></DialogHeader>{clientState.localWorkspace && <Button className="w-full h-11" disabled={busy} onClick={handleLocalSignIn}><ShieldCheck />Continue in Local Workspace</Button>}<Button className="google-signin w-full h-11" variant="outline" disabled={busy} onClick={() => signIn('google')}><svg aria-hidden="true" viewBox="0 0 24 24" className="size-[18px]"><path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"/><path fill="#FBBC05" d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98 3.09z"/><path fill="#EA4335" d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"/></svg>Continue with Google{cloudOnlyLabel}</Button><Button variant="outline" className="w-full h-11" disabled={busy} onClick={() => signIn('lovable')}><LovableMark />Continue with Lovable{cloudOnlyLabel}</Button>{error && <p role="alert" className="text-sm text-destructive">{error}</p>}<p className="text-xs text-muted-foreground text-center">{clientState.localWorkspace ? 'Local Workspace stores report summaries in this browser only—submitted content is never saved.' : 'Only you can access your saved reports.'}</p></DialogContent></Dialog></>;
}
export function AppShell({ children }: { children: ReactNode }) {
  const path = useRouterState({ select: s => s.location.pathname });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notice, setNotice] = useState(false);
  const { user, signOutUser } = useShield();
  const page = navigation.find(n => n.to === path)?.label || (path === '/results' ? 'Analysis Report' : path === '/about' ? 'About AI Scam Shield' : 'Page Not Found');
  return <div className="app-layout"><aside className={`sidebar ${mobileOpen ? 'is-open' : ''}`}><Link to="/" className="brand" onClick={() => setMobileOpen(false)}><span className="brand-icon"><ShieldCheck strokeWidth={1.7}/></span><span>AI Scam Shield<small>DETECT. EXPLAIN. PREVENT.</small></span></Link><Button className="mobile-close" variant="ghost" size="icon" aria-label="Close navigation" onClick={() => setMobileOpen(false)}><X/></Button><div className="nav-label">WORKSPACE</div><nav>{navigation.map(n => <Button asChild key={n.to} variant="ghost" className={`nav-link ${path === n.to ? 'active' : ''}`}><Link to={n.to} onClick={() => setMobileOpen(false)}><n.icon size={19}/>{n.label}{path === n.to && <ChevronRight className="ml-auto"/>}</Link></Button>)}</nav><div className="sidebar-protection"><div className="protection-emblem"><ShieldCheck size={32}/><span className="status-dot"/></div><h3>A little caution.<br/>A lot of protection.</h3><p>Pause before you click.<br/>We’ll help you check.</p><Button asChild variant="outline" size="sm"><Link to="/scan" onClick={() => setMobileOpen(false)}>Start a scan<ArrowUpRight/></Link></Button></div><div className="sidebar-bottom"><Button asChild variant="ghost" className={`nav-link ${path === '/about' ? 'active' : ''}`}><Link to="/about" onClick={() => setMobileOpen(false)}><Info/>About Scam Shield</Link></Button><Button asChild variant="ghost" className="nav-link"><Link to="/awareness" onClick={() => setMobileOpen(false)}><CircleHelp/>Safety & support</Link></Button><div className="sidebar-footer"><span className="status-dot"/>Privacy-first analysis<span>v1.0</span></div></div></aside>{mobileOpen && <div className="mobile-scrim" onClick={() => setMobileOpen(false)}/>}<div className="workspace"><header className="topbar"><div className="flex items-center gap-3"><Button className="mobile-menu" variant="ghost" size="icon" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu/></Button><span className="text-muted-foreground text-sm hidden sm:inline">Workspace</span><ChevronRight className="text-muted-foreground hidden sm:block" size={14}/><span className="text-sm font-medium">{page}</span></div><div className="flex items-center gap-4"><span className="privacy-status hidden md:flex"><span className="status-dot"/>Private & secure</span><Button variant="ghost" size="icon" aria-label="Safety notifications" onClick={() => setNotice(true)}><Bell size={18}/></Button><span className="header-divider"/>{user ? <><span className="user-avatar" title={user.email}>{(user.email || 'U').slice(0, 1).toUpperCase()}</span><Button variant="ghost" size="icon" aria-label="Sign out" onClick={() => void signOutUser()}><LogOut/></Button></> : <SignIn compact/>}</div></header><main className="main-content">{children}<footer className="page-footer"><span><ShieldCheck size={14}/> Detect. Explain. Prevent.</span><span>Made for a safer digital world <span className="footer-dot">•</span> AI Scam Shield</span></footer></main></div><Dialog open={notice} onOpenChange={setNotice}><DialogContent><DialogHeader><DialogTitle>Your safety briefing</DialogTitle><DialogDescription>Keep these essentials in mind.</DialogDescription></DialogHeader><div className="space-y-4 text-sm"><p className="flex gap-3"><Check className="text-success shrink-0" size={18}/>Never share OTPs, PINs or passwords, even with someone claiming to be your bank.</p><p className="flex gap-3"><Phone className="text-primary shrink-0" size={18}/>If money is lost to a scam in India, call 1930 immediately and report at cybercrime.gov.in.</p></div></DialogContent></Dialog></div>;
}
