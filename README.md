# Public HTTPS monitor

Only www.sxil-d9f7dbea47c2447.dynv6.net is monitored. All results here are public.

1. In Actions, run **Public HTTPS monitor** on main with **preflight**. Verify receipt of the issue mention in your preferred notification channel and subscribe to the issue. A successful run only verifies that GitHub saved the mention. Enable failed workflow notifications too.
2. Once the site is ready, manually run **observe**. Compare the first good certificate and DNS observations with an independent live check. The first saved result enables daily checks at 05:17 UTC, even if that first check failed.
3. Review the issue on any alert. The log records successful HTTPS checks, the public leaf certificate details and a digest of each nonempty DNS record set. A DNS section indicates the expected public CNAME matched. Challenge TXT is checked only without a delegation CNAME. CAA covers the immediate parent zone. DNS changes require review. The page and raw DNS values are discarded.
4. A newer certificate of the same key type with a different serial, new fingerprint and later expiry is a **candidate**. A second observation at least a day later is flagged separately. Verify uninterrupted control and provider history, including the absence of manual reissuance. After confirming the first natural renewal, save the evidence, disable the workflow here and request approval before cleanup. Nothing automatically changes the site or certificate.

Daily evidence commits keep the public repository active. Expiry alerts use 30, 14, 7, 3 and 1 day thresholds. GitHub can delay or miss scheduled runs. A gap exceeding 26 hours is flagged on the next observation. If no run starts, this workflow cannot send an alert. The owner should periodically check the history. Keep the repository public and use the standard Linux runner. No third-party Actions, stored credentials or artifacts are needed.

## Repeated failures

The site has 30 seconds to respond to HTTP. A connection, TLS or HTTP timeout gets up to three attempts in total, with pauses of 3 and 6 seconds. A DNS timeout retries only the DNS check. An invalid certificate or other definite failure is reported immediately. When a retry succeeds, the attempt count appears in the daily evidence and job summary. A recovered timeout does not trigger a mention. Certificate changes, expiry thresholds and independent failures still trigger their usual alerts.

Check the run summary and daily evidence for current health. **A green run can record an ongoing outage.** The `ok` field describes HTTPS only. Incomplete DNS checks or a wrong route can produce `partial_dns` with error codes and hashes of available records.

The monitor mentions the owner and marks the workflow failed for a newly reported site or DNS failure. Repeated observations retain the fault codes and reuse the original `notice_run`. The issue job checks for a matching bot mention, including in closed issues, before suppressing another mention and workflow failure. If the latest mention is missing, the next check retries it unless a new event supersedes it. GitHub saving a mention does not prove email delivery. Monitoring job errors still fail the workflow.

A change in the fault code, DNS records or observed certificate, a recovery or a recurrence triggers a fresh review when relevant. Certificate review events, expiry thresholds and observation gaps remain independent triggers. The first detailed fault after the old generic HTTPS error is treated as new because the old evidence cannot establish its cause.

The first observation that passes both HTTPS and DNS establishes the DNS baseline. During setup, a change from the last complete DNS sample is flagged once. After setup, deviations from the baseline remain visible in the daily evidence.

Only a CAA resolver timeout triggers a second check of the same public parent name over verified HTTPS. Google and Cloudflare must both return a complete NOERROR response with no answer or alias before the monitor accepts an empty CAA result. Otherwise the timeout remains a fault. The run summary and `caa_fallback` record this check separately so switching between confirmed empty results and ordinary empty results does not trigger alerts.

Run `python3 -B -m unittest` for offline checks. After editing `monitor.py`, update its SHA-256 in the workflow.
