SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-22s\033[0m %s\n",$$1,$$2}'

install: ## npm install
	npm install --no-fund --no-audit

test: ## Unit tests: CDK assertions + attestation/CMS code (offline)
	npx jest
	python3 -m unittest discover -s apps/vault/tests -p 'test_*.py'

synth: ## cdk synth (needs AWS credentials for the admin principal lookup)
	@. scripts/lib.sh && cdk synth

deploy: ## Deploy VPC + EKS Auto Mode cluster + confidential infra, configure kubectl
	scripts/deploy.sh

enable-network-policy: ## Turn on NetworkPolicy enforcement (VPC CNI controller)
	scripts/enable-network-policy.sh

isolated: ## Deploy isolated-sandbox demos
	scripts/isolated-up.sh

verify-isolated: ## Check isolated-sandbox properties
	scripts/verify-isolated.sh

genpolicy: ## Download + verify eks-nitro-sandbox-genpolicy
	scripts/install-genpolicy.sh

confidential: ## Build image, generate Cedar policy, pin PCR17 in KMS, deploy vault
	scripts/confidential-up.sh

verify-confidential: ## Positive + negative attestation tests
	scripts/verify-confidential.sh

all: deploy enable-network-policy isolated verify-isolated confidential verify-confidential ## Everything, end to end

destroy: ## Delete workloads and both stacks
	scripts/destroy.sh

.PHONY: help install test synth deploy enable-network-policy isolated verify-isolated genpolicy confidential verify-confidential all destroy
