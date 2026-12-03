# Gate tools are pinned in tools/go.mod so no library module depends on
# them. TOOLS is absolute because the gate runs inside each module.
TOOLS := $(CURDIR)/tools/go.mod
TOOL := go tool -modfile=$(TOOLS)

# MODULES lists every library module. Each has its own go.mod and
# .golangci.yml, and the gate runs in each one.
MODULES := . oidc saml pgstore

# pgstore's tests need PostgreSQL 15 or newer, named by
# AUTHKIT_TEST_POSTGRES; without it they fail rather than skip. To start
# one locally: make postgres.
PG_IMAGE := postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328

# The repository is private for now, so Go must fetch the root module
# directly rather than through the public proxy. Remove once it is public.
export GOPRIVATE := github.com/jmurray2011/authkit

.PHONY: check fmt fuzz postgres

# check is the definition of done. Every step must pass in every module.
check:
	@out="$$($(TOOL) gofumpt -l .)"; if [ -n "$$out" ]; then echo "gofumpt: unformatted files:"; echo "$$out"; exit 1; fi
	@set -e; for m in $(MODULES); do \
		echo "== $$m"; \
		(cd $$m && \
		 echo "go vet ./..." && go vet ./... && \
		 echo "golangci-lint run" && $(TOOL) golangci-lint run && \
		 echo "go test -race ./..." && go test -race ./... && \
		 echo "govulncheck ./..." && $(TOOL) govulncheck ./...); \
	done

fmt:
	$(TOOL) gofumpt -w .

fuzz:
	go test -run '^$$' -fuzz '^FuzzEmailDomain$$' -fuzztime 30s .
	go test -run '^$$' -fuzz '^FuzzDecodeCBOR$$' -fuzztime 30s ./passkey
	go test -run '^$$' -fuzz '^FuzzParseAuthData$$' -fuzztime 30s ./passkey

postgres:
	docker run -d --name authkit-postgres -p 5432:5432 \
		-e POSTGRES_USER=authkit -e POSTGRES_PASSWORD=authkit -e POSTGRES_DB=authkit_test $(PG_IMAGE)
	@echo 'export AUTHKIT_TEST_POSTGRES=postgres://authkit:authkit@127.0.0.1:5432/authkit_test'
