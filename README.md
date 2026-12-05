# Public HTTPS monitor

Only www.sxil-d9f7dbea47c2447.dynv6.net is monitored. All results here are public.

1. In Actions, run **Public HTTPS monitor** on main with **preflight**. Verify receipt of the issue mention in your preferred notification channel and subscribe to the issue. A successful run only verifies that GitHub saved the mention. Enable failed workflow notifications too.
2. Once the site is ready, manually run **observe**. Compare the first good certificate and DNS observations with an independent live check. The first saved result enables daily checks at 05:17 UTC, even if that first check failed.
3. Review the issue on any alert. The log records successful HTTPS checks, the public leaf certificate details and a digest of each nonempty DNS record set. A DNS section indicates the expected public CNAME matched. Challenge TXT is checked only without a delegation CNAME. CAA covers the immediate parent zone. DNS changes require review. The page and raw DNS values are discarded.
4. A newer certificate of the same key type with a different serial, new fingerprint and later expiry is a **candidate**. A second observation at least a day later is flagged separately. Verify uninterrupted control and provider history, including the absence of manual reissuance. After confirming the first natural renewal, save the evidence, disable the workflow here and request approval before cleanup. Nothing automatically changes the site or certificate.

Daily evidence commits keep the public repository active. Expiry alerts use 30, 14, 7, 3 and 1 day thresholds. GitHub can delay or miss scheduled runs. A gap exceeding 26 hours is flagged on the next observation. If no run starts, this workflow cannot send an alert. The owner should periodically check the history. Keep the repository public and use the standard Linux runner. No third-party Actions, stored credentials or artifacts are needed.
