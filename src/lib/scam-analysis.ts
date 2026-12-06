import { z } from 'zod';
export const scanTypes = ['message', 'email', 'url', 'offer'] as const;
export type ScanType = typeof scanTypes[number];
export const scanInput = z.object({ type: z.enum(scanTypes), content: z.string().trim().min(8, 'Enter at least 8 characters.').max(12000), sender: z.string().max(254).default(''), subject: z.string().max(300).default('') }).superRefine((v, ctx) => {
  if (v.type === 'url') { try { const u = new URL(v.content); if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.')) throw new Error(); } catch { ctx.addIssue({ code: 'custom', path: ['content'], message: 'Enter a complete http:// or https:// website URL.' }); } }
  if (v.type === 'email' && v.sender && !z.email().safeParse(v.sender).success) ctx.addIssue({ code: 'custom', path: ['sender'], message: 'Enter a valid sender email address.' });
});
export type ScanInput = z.infer<typeof scanInput>;
export const reportSchema = z.object({ score: z.number().int().min(0).max(100), category: z.string().max(100), summary: z.string().max(1200), confidence: z.enum(['Low', 'Moderate', 'High']), indicators: z.array(z.object({ title: z.string().max(100), explanation: z.string().max(600), weight: z.number().int().min(0).max(100) })).max(12), actions: z.array(z.string().max(500)).min(1).max(8), limitations: z.string().max(1000) });
export type AIReport = z.infer<typeof reportSchema>;
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Report = AIReport & { level: RiskLevel; type: ScanType; date: string; id: string; source: 'AI + rules' | 'Rules only'; reputation: string; calculation: string; saved: boolean };
export function classifyRisk(score: number): RiskLevel { return score >= 90 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 30 ? 'MEDIUM' : 'LOW'; }
export function extractUrls(input: Pick<ScanInput, 'type' | 'content' | 'subject'>) {
  if (input.type === 'url') return [input.content];
  const text = input.type === 'email' && input.subject ? `${input.content} ${input.subject}` : input.content;
  return (text.match(/https?:\/\/[^\s<>]+/gi) || []).map(u => u.replace(/[.,;:!?)}\]]+$/, ''));
}
export function analyseRules(input: ScanInput) {
  const text = input.type === 'email' && input.subject ? `${input.content} ${input.subject}` : input.content;
  const indicators: AIReport['indicators'] = [];
  const add = (title: string, explanation: string, weight: number) => indicators.push({ title, explanation, weight });
  if (/\b(urgent|immediately|within \d+ (hours?|minutes?)|account.{0,15}(blocked|suspended)|last chance|act now)\b/i.test(text)) add('Pressure to act quickly', 'Urgency can stop you from checking whether a request is genuine.', 15);
  if (/\b(share|send|provide|enter|verify|confirm).{0,60}\b(otp|password|pin|bank details|card number|cvv)\b/i.test(text)) add('Sensitive information requested', 'Do not share an OTP, password, PIN or banking credentials with a sender.', 35);
  if (/\b(registration fee|processing fee|advance payment|pay.{0,25}(fee|claim|prize)|deposit.{0,25}(job|unlock))\b/i.test(text)) add('Upfront payment request', 'Fees to receive a job or prize are a common advance-payment scam signal.', 30);
  if (/\b(guaranteed.{0,20}(returns?|profit)|double your money|\d{2,3}%.{0,15}(daily|weekly)|won.{0,25}(lottery|prize)|selected.{0,25}(winner|prize))\b/i.test(text)) add('Unrealistic reward or return', 'Unexpected winnings and guaranteed high returns need independent verification.', 30);
  if (/\b(anydesk|teamviewer|quicksupport|rustdesk)\b|\b(scan|open).{0,25}\bqr\b.{0,25}\b(receive|claim|refund|cashback)\b/i.test(text)) add('Remote access or QR receive lure', 'Never install remote-access apps or scan a QR code to receive money or refunds.', 30);
  if (/\b(police|cbi|customs|trai|ncb|enforcement directorate)\b.{0,45}\b(arrest|warrant|parcel|money laundering|transfer|fine)\b/i.test(text)) add('Authority impersonation pressure', 'Law enforcement agencies do not demand urgent payments or “digital arrest” transfers over calls.', 35);
  const urls = extractUrls(input);
  for (const raw of urls.slice(0, 5)) { try {
    const url = new URL(raw);
    if (url.protocol === 'http:') add('Unencrypted website address', 'HTTP does not encrypt traffic. HTTPS alone would not prove legitimacy either.', 15);
    if (url.username || url.password) add('Misleading address format', 'The text before @ can disguise the actual destination domain.', 30);
    if (/xn--|\d{1,3}(\.\d{1,3}){3}|(bank|paypal|sbi|amazon).{0,20}(verify|kyc|secure|login)/i.test(url.hostname)) add('Suspicious domain structure', 'Brand-like names, encoded characters or IP addresses can imitate a trusted website.', 25);
    if (/\.(xyz|top|click|work)$/i.test(url.hostname)) add('Domain needs verification', 'This domain ending is not proof of fraud, but deserves extra checking in unsolicited messages.', 10);
    if (/^(bit\.ly|tinyurl\.com|t\.co)$/i.test(url.hostname)) add('Shortened link', 'A shortened link hides the destination. Verify it without opening it.', 10);
  } catch { /* Malformed embedded links are not visited. */ } }
  const score = Math.min(100, indicators.reduce((sum, i) => sum + i.weight, 0));
  return { score, indicators };
}
function deriveRuleCategory(type: ScanType, indicators: AIReport['indicators'], score: number, knownMalicious: boolean) {
  if (knownMalicious) return 'Verified threat match';
  const titles = new Set(indicators.map(i => i.title));
  if (titles.has('Authority impersonation pressure')) return 'Authority impersonation scam';
  if (titles.has('Remote access or QR receive lure')) return 'UPI / remote-access fraud';
  if (titles.has('Sensitive information requested')) return 'Credential or OTP phishing';
  if (titles.has('Upfront payment request')) return type === 'offer' ? 'Advance-fee job or offer scam' : 'Advance-payment scam signal';
  if (titles.has('Unrealistic reward or return')) return 'Reward or investment lure';
  if (titles.has('Suspicious domain structure') || titles.has('Misleading address format')) return 'Suspicious link or impersonation';
  if (score >= 30) return 'Suspicious pattern indicators';
  if (score > 0) return 'Minor verification notice';
  return 'No obvious scam patterns';
}
export function buildRuleReport(
  data: ScanInput,
  rules: ReturnType<typeof analyseRules>,
  reputation: string,
  knownMalicious: boolean,
  aiConfigured: boolean,
): Report {
  const score = knownMalicious ? 100 : rules.score;
  const level = classifyRisk(score);
  const category = deriveRuleCategory(data.type, rules.indicators, score, knownMalicious);
  const summary =
    level === 'CRITICAL' || level === 'HIGH'
      ? `Detected ${rules.indicators.length} strong fraud or phishing warning pattern${rules.indicators.length === 1 ? '' : 's'} using rule-based inspection. Do not reply, click links, or share credentials or money.`
      : level === 'MEDIUM'
        ? 'Detected moderate warning signals that require independent verification before you proceed. Check the sender or website through an official source.'
        : 'No obvious high-risk fraud patterns were matched in this text, though subtle social-engineering scams may still exist without contextual AI analysis.';
  const actions: string[] = [];
  if (data.type === 'url') actions.push('Do not sign in or enter personal details unless you verified the exact official domain yourself.');
  else if (data.type === 'offer') actions.push('Verify the job, prize, or investment directly on the organisation’s official careers or regulator portal.');
  else actions.push('Verify the sender independently using an official app, website, or known phone number—never via reply links.');
  actions.push('Never share an OTP, PIN, password, or bank details, or pay an upfront fee to claim a job or reward.');
  if (score >= 60) actions.push('If money or credentials have already been shared in India, call 1930 immediately and report at cybercrime.gov.in.');
  const confidence: AIReport['confidence'] = rules.indicators.length >= 2 ? 'Moderate' : 'Low';
  const limitations = aiConfigured
    ? 'Live AI analysis was temporarily unavailable, so this report relies on local rule patterns only and did not verify sender or domain ownership.'
    : 'Local rule-based analysis was used because no AI gateway or Gemini API key is configured on this server. Sender identity and domain ownership were not verified, and no website was opened.';
  return {
    score,
    category,
    summary,
    confidence,
    indicators: rules.indicators,
    actions,
    limitations,
    level,
    type: data.type,
    date: new Date().toISOString(),
    id: crypto.randomUUID(),
    source: 'Rules only',
    reputation,
    calculation: `Rule weights total ${rules.score}/100, capped at 100.${knownMalicious ? ' Verified malicious URL overrides score to 100.' : ''}`,
    saved: false,
  };
}
export const examples: Record<ScanType, string> = {
  message: 'Dear customer, your bank account will be blocked within 2 hours. Complete KYC immediately at http://sbi-kyc-verify.xyz and enter your OTP to avoid suspension.',
  email: 'Hi team, our weekly project meeting is scheduled for Thursday at 10 AM. Please review the agenda before the meeting. Thanks, Priya.',
  url: 'http://sbi-kyc-verify.xyz/login',
  offer: 'Congratulations! You are selected for a work-from-home job earning ₹50,000 per week. Pay a registration fee of ₹1,999 immediately to secure your position.',
};
