# LOCKUP backend v6.2 (Replit file store)
Vercel Blob store lockup-db suspended 2026-12-20 (usageQuotaExceeded, BlobStoreSuspendedError) -> register 500, health users:0. New Blob store creation blocked: usage_threshold_limits_reached.
Fix: same v6 polling contract, entity store in local data-v6.json (atomic debounced save), no dependencies. Run: node server.js (PORT env). Vercel lockup-api proxies to this Replit deployment so app/web domain unchanged.
Old Blob data (2 users) inaccessible while suspended; fresh IDs needed. If Blob unsuspends at quota reset, data may be recoverable then.
