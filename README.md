# ZTNA local proof of concept

This repository contains the first vertical slice from the architecture design:

`client -> Go proxy (JWT + scope enforcement) -> sample backend`

## Run locally

Set the Auth0 application values, then start the backend and proxy:

```sh
export AUTH0_ISSUER="https://YOUR_TENANT_REGION.auth0.com/"
export AUTH0_AUDIENCE="https://your-api"
export REQUIRED_SCOPE="backend:read"

go run ./cmd/backend
go run ./cmd/proxy
```

The proxy derives the JWKS URL from `AUTH0_ISSUER`. Set `AUTH0_JWKS_URL` explicitly when needed. Requests without a valid bearer token receive `401`; valid tokens without the required scope receive `403`.

```sh
curl -i http://localhost:8080/health
curl -i -H "Authorization: Bearer $ACCESS_TOKEN" http://localhost:8080/health
```

Run the focused tests with:

```sh
go test ./...
```

## Publish to Docker Hub

The GitHub Actions workflow builds and publishes the proxy image on pushes to
`main` and version tags such as `v1.0.0`. Pull requests build the image without
publishing it.

Add these repository secrets before enabling publishing:

- `DOCKERHUB_USERNAME`: Docker Hub username
- `DOCKERHUB_TOKEN`: Docker Hub access token with push permission

The published image is:

```text
DOCKERHUB_USERNAME/ztna-proxy:latest
```
