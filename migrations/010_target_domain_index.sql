-- 2026-02-10: Add target_domain indexes + rename polis.post.updated

CREATE INDEX idx_ds_events_payload_target_domain
  ON public.ds_events ((payload->>'target_domain'));

CREATE INDEX idx_ds_events_type_target_domain
  ON public.ds_events (type, (payload->>'target_domain'));

-- Rename existing events
UPDATE public.ds_events
  SET type = 'polis.post.republished'
  WHERE type = 'polis.post.updated';
