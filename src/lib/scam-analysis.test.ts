import { describe, expect, it } from 'vitest';
import { analyseRules, buildRuleReport, classifyRisk, scanInput, examples } from './scam-analysis';
const input = (content: string, type: 'message' | 'email' | 'url' | 'offer' = 'message') => scanInput.parse({ type, content });
describe('Risk classifications', () => {
  it('uses LOW for no obvious indicators, without a safe category', () => expect(classifyRisk(0)).toBe('LOW'));
  it('classifies some concerning indicators as MEDIUM', () => expect(classifyRisk(30)).toBe('MEDIUM'));
  it('classifies multiple significant indicators as HIGH', () => expect(classifyRisk(60)).toBe('HIGH'));
  it('classifies strong malicious evidence as CRITICAL', () => expect(classifyRisk(90)).toBe('CRITICAL'));
});
describe('Required prototype cases', () => {
  it('detects fake bank KYC messages', () => expect(analyseRules(input(examples.message)).score).toBeGreaterThanOrEqual(60));
  it('detects suspicious WhatsApp prizes', () => expect(analyseRules(input('You won a lottery prize. Pay a processing fee immediately to claim your reward.')).score).toBeGreaterThanOrEqual(60));
  it('detects fake job registration fees', () => expect(analyseRules(input(examples.offer, 'offer')).indicators.some(i => i.title === 'Upfront payment request')).toBe(true));
  it('detects suspicious phishing URL structure', () => expect(analyseRules(input(examples.url, 'url')).score).toBeGreaterThanOrEqual(30));
  it('does not flag a normal informational email', () => expect(analyseRules(input(examples.email, 'email')).score).toBe(0));
  it('does not flag legitimate promotional language alone', () => expect(analyseRules(input('Our summer collection is now available. Save 20% on selected items at our store this weekend.')).score).toBe(0));
  it('validates complete website addresses', () => expect(scanInput.safeParse({ type: 'url', content: 'javascript:alert(1)' }).success).toBe(false));
  it('caps the sum of rule indicator weights at 100', () => expect(analyseRules(input(`${examples.message} You won a lottery prize. Pay a processing fee immediately.`)).score).toBe(100));
  it('handles trailing sentence punctuation on URLs inside messages', () => expect(analyseRules(input('Check this link now: http://sbi-kyc-verify.xyz.')).indicators.some(i => i.title === 'Domain needs verification')).toBe(true));
  it('ignores leftover subject values for non-email scans', () => expect(analyseRules(scanInput.parse({ type: 'message', content: 'Hello, checking in on our Thursday meeting.', subject: 'Urgent account blocked' })).score).toBe(0));
  it('builds a descriptive category and India helpline action for high-risk rule reports', () => {
    const parsed = input(examples.message);
    const report = buildRuleReport(parsed, analyseRules(parsed), 'Not checked', false, false);
    expect(report.category).toBe('Credential or OTP phishing');
    expect(report.actions.some(a => a.includes('1930'))).toBe(true);
  });
});
