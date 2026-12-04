### Fixed — `Session.WaitForResult` survives a cut long-poll (CA HA)

- **What:** when a `GET /session/{id}` long-poll fails with a `*NetworkError` (connection cut, timeout) or an HTTP 5xx
  `*APIError` (502/503/504 especially), `WaitForResult` now polls again after an exponential backoff with jitter —
  d = min(5 s, 0.5 s·2^(n−1)) for the n-th consecutive failure, waiting a random [d/2, d] — instead of returning the error
  at once. The retries stay inside the wait's deadline (`MaxWait` / `ExpiresAt` + grace / discovery `sessionTtl`): when
  the next wait would reach it, the last error is returned. ctx cancellation ends the wait at once. 4xx (404 session not
  found, 400, 401, 403) and every other error are returned without a retry; a COMPLETE result returns as before.
  `QR.Result` waits through `WaitForResult` and gets the same behaviour. `Poll` (one call) is unchanged. No API change.
- **Why:** the CA runs two app instances behind the proxy since 2026-12-03; when the instance behind a connection changes,
  the long-poll is cut and the RP saw a hard error in the middle of a session the citizen was still answering.
- **Where:** `session.go` (`WaitForResult`, `retryablePollError`, `pollBackoff`), `session_retry_test.go`.
- **Verified (CI):** `TestWaitForResult_RetryCutConnection`, `_Retry503`, `_404NotRetried`, `_RetryDeadline`,
  `_RetryCancel`, `TestPollBackoff`. The TS, .NET and Java SDKs get the same rule.
