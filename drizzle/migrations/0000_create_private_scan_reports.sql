CREATE TABLE public.scan_reports (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL, scan_type text NOT NULL CHECK (scan_type IN ('message','email','url','offer')), risk_level text NOT NULL CHECK (risk_level IN ('LOW','MEDIUM','HIGH','CRITICAL')), risk_score integer NOT NULL CHECK (risk_score BETWEEN 0 AND 100), category text NOT NULL, report jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
GRANT SELECT, INSERT, DELETE ON public.scan_reports TO authenticated;
GRANT ALL ON public.scan_reports TO service_role;
ALTER TABLE public.scan_reports ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Read own scan reports" ON public.scan_reports FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);
CREATE POLICY "Create own scan reports" ON public.scan_reports FOR INSERT TO authenticated WITH CHECK ((select auth.uid()) = user_id);
CREATE POLICY "Delete own scan reports" ON public.scan_reports FOR DELETE TO authenticated USING ((select auth.uid()) = user_id);
CREATE INDEX scan_reports_user_date_idx ON public.scan_reports(user_id, created_at DESC);