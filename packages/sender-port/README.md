# @archwayai/sender-port

Zero-dependency mail delivery port, unified HMAC-SHA256 suppressions (surviving PII erasure), RFC 8058 one-click unsubscribe, per-shop deliverability circuit breaker (`<0.3%` complaint / `>=5%` hard-bounce isolating marketing from transactional/support streams), and Resend Standard Webhooks & AWS SES v2 feedback parsers.

Designed for multi-stream growth apps:

- **Campaigns** (`marketing` & `transactional` streams)
- **Reviews** (`reviews_request` stream — honors marketing unsubscribes & complaints automatically)
- **Helpdesk / Support** (`support` stream — isolated from marketing deliverability pauses while honoring hard-bounce & erasure tombstones)
