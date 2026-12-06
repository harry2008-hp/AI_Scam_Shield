import { useState } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useServerFn } from '@tanstack/react-start';
import { MessageSquare, Mail, Link2, BriefcaseBusiness, ScanLine, LockKeyhole, ArrowRight, Sparkles, LoaderCircle, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { scanContent } from '@/lib/scan.functions';
import { scanInput, examples, type ScanType } from '@/lib/scam-analysis';
import { useShield } from './shield-context';
export const modes = [{ type: 'message', label: 'Message', icon: MessageSquare }, { type: 'email', label: 'Email', icon: Mail }, { type: 'url', label: 'Website URL', icon: Link2 }, { type: 'offer', label: 'Offer', icon: BriefcaseBusiness }] as const;
export function Scanner({ compact = false }: { compact?: boolean }) {
  const [mode, setMode] = useState<ScanType>('message');
  const [content, setContent] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const { user, setResult, addReport, saveReportToWorkspace } = useShield();
  const scan = useServerFn(scanContent);
  const navigate = useNavigate();
  async function submit() {
    const parsed = scanInput.safeParse({
      type: mode,
      content,
      sender: mode === 'email' ? sender : '',
      subject: mode === 'email' ? subject : '',
    });
    if (!parsed.success) { setError(parsed.error.issues[0]?.message || 'Check your input.'); return; }
    setError(''); setBusy(true);
    try { let report = await scan({ data: parsed.data });
      if (user) { try { report = await saveReportToWorkspace(report); } catch { report = { ...report, saved: false }; } }
      setResult(report); addReport(report); await navigate({ to: '/results' });
    } catch { setError('Analysis could not be completed. Your input is preserved; please try again.'); } finally { setBusy(false); }
  }
  return <section className={`scanner-panel ${compact ? 'compact' : ''}`}><div className="panel-title"><div className="flex items-center gap-2.5"><ScanLine size={19} className="text-primary"/><h2>Scan something suspicious</h2></div><span className="mini-badge"><Sparkles size={12}/>AI-powered</span></div><p className="panel-subtitle">Not sure if it’s a scam? Let’s take a closer look.</p><div className="scanner-tabs" role="tablist" aria-label="Content type">{modes.map(m => <Button key={m.type} role="tab" aria-selected={mode === m.type} variant="ghost" disabled={busy} className={`scanner-tab ${mode === m.type ? 'selected' : ''}`} onClick={() => { setMode(m.type); setContent(''); setSender(''); setSubject(''); setError(''); }}><m.icon size={17}/>{m.label}</Button>)}</div><form onSubmit={e => { e.preventDefault(); void submit(); }}><div className="input-caption"><label htmlFor="scan-content">{mode === 'url' ? 'Website address' : mode === 'email' ? 'Email content' : mode === 'offer' ? 'Offer details' : 'Message content'}</label><Button type="button" variant="link" size="sm" disabled={busy} onClick={() => { setContent(examples[mode]); if (mode === 'email') { setSender('priya@example.com'); setSubject('Weekly project meeting'); } setError(''); }}><Sparkles size={13}/>Try an example</Button></div>{mode === 'email' && <div className="email-fields"><div><label htmlFor="sender">Sender email</label><input id="sender" type="email" placeholder="sender@example.com" value={sender} onChange={e => setSender(e.target.value)} disabled={busy}/></div><div><label htmlFor="subject">Subject</label><input id="subject" placeholder="Email subject" value={subject} onChange={e => setSubject(e.target.value)} disabled={busy}/></div></div>}{mode === 'url' ? <input id="scan-content" className="url-input" placeholder="https://example.com" value={content} onChange={e => setContent(e.target.value)} disabled={busy} maxLength={12000}/> : <textarea id="scan-content" placeholder={mode === 'message' ? 'Paste an SMS, WhatsApp, Telegram or social media message here…' : mode === 'offer' ? 'Paste a job offer, investment opportunity, prize or shopping offer…' : 'Paste the email you want to check…'} value={content} onChange={e => setContent(e.target.value)} maxLength={12000} disabled={busy}/>}<div className="input-note"><span>Remove passwords, OTPs and personal information first.</span><span>{content.length.toLocaleString()} / 12,000</span></div>{error && <p role="alert" className="input-error">{error}</p>}<div className="scanner-bottom"><span className="privacy-note"><LockKeyhole size={13}/>Your submitted content is not stored</span><div className="flex gap-2">{content && <Button type="button" variant="ghost" size="icon" title="Clear content" aria-label="Clear content" disabled={busy} onClick={() => { setContent(''); setSender(''); setSubject(''); }}><Trash2/></Button>}<Button type="submit" disabled={busy} className="analyse-button">{busy ? <LoaderCircle className="animate-spin"/> : <ScanLine/>}{busy ? 'Analysing…' : 'Analyse content'}{!busy && <ArrowRight/>}</Button></div></div>{busy && <div role="status" className="scan-progress">Checking warning patterns and analysing context. This can take a moment.</div>}</form></section>;
}
