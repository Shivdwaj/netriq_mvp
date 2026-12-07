# External TLS Certificates

Never commit private TLS keys (`key.pem`, `*.key`, `*.pem`) to this repository.

For production deployments, mount an externally managed certificate directory via `TLS_SSL_DIR`:
- `cert.pem`: fullchain server certificate for your deployment hostname
- `key.pem`: private key with restrictive permissions (`0600`)

For local Docker development only, generate ephemeral self-signed certs in an untracked directory (excluded by `.gitignore`):
```bash
openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
  -keyout ./docker/ssl/key.pem -out ./docker/ssl/cert.pem \
  -subj "/CN=localhost"
```
